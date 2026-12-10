"""Bounded read-only workspace scanning."""

from __future__ import annotations

import os
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath

from cra_mcp.config import AppConfig, load_config
from cra_mcp.engine.facts import WorkspaceFacts
from cra_mcp.errors import GuardError, McpErrorCode
from cra_mcp.pack.scan_policy import ScanPolicy, is_ignored, load_scan_policy
from cra_mcp.workspace.guard import resolve_path_under_root, resolve_realpath

__all__ = ["ScanResult", "scan_workspace"]

_O_RDONLY = getattr(os, "O_RDONLY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


@dataclass(frozen=True)
class _ScannableFile:
    rel: str
    entry_path: Path
    safe_path: Path


def _read_file_snippet(entry_path: Path, max_bytes: int) -> str:
    flags = _O_RDONLY
    if _O_NOFOLLOW:
        flags |= _O_NOFOLLOW
    fd = os.open(entry_path, flags)
    try:
        data = os.read(fd, max_bytes)
    finally:
        os.close(fd)
    return data.decode("utf-8", errors="ignore")


@dataclass(frozen=True)
class ScanResult:
    facts: WorkspaceFacts


def _app_config() -> AppConfig:
    loaded = load_config()
    app = loaded["app"]
    assert isinstance(app, AppConfig)
    return app


def _posix_relative(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _is_secret_path(relative_posix: str, config: AppConfig) -> bool:
    for pattern in config.secret_path_globs:
        if PurePosixPath(relative_posix).match(pattern, case_sensitive=True):
            return True
        core = pattern.strip("*").strip("/")
        if core and core in relative_posix.split("/"):
            return True
    return False


def _allows_text_read(relative_posix: str, config: AppConfig) -> bool:
    """Return True when this path may be snippet-read for text signals.

    Only allowlisted filenames are read (not every ``.md``/``.txt``), so
    docs-heavy trees do not exhaust ``max_total_text_read_bytes``.
    """
    if _is_secret_path(relative_posix, config):
        return False
    name = PurePosixPath(relative_posix).name
    for pattern in config.text_signal_filename_patterns:
        if fnmatch(name, pattern):
            return True
    if any(name.endswith(ext) for ext in config.text_signal_extensions):
        return True
    return False


def _detect_text_signals(snippet: str, config: AppConfig) -> set[str]:
    hits: set[str] = set()
    for signal_id, markers in config.text_signal_markers.items():
        if any(marker in snippet for marker in markers):
            hits.add(signal_id)
    return hits


def _matches_pattern(relative_posix: str, pattern: str) -> bool:
    return PurePosixPath(relative_posix).match(pattern, case_sensitive=True)


def _record_secret_inode(secret_inodes: set[int], entry_path: Path, safe_path: Path) -> None:
    for candidate in (entry_path, safe_path):
        try:
            secret_inodes.add(candidate.stat().st_ino)
        except OSError:
            continue


def _collect_secret_inodes(
    root: Path,
    files: list[_ScannableFile],
    cfg: AppConfig,
) -> set[int]:
    secret_inodes: set[int] = set()
    for item in files:
        if _is_secret_path(item.rel, cfg):
            _record_secret_inode(secret_inodes, item.entry_path, item.safe_path)
        try:
            resolved_rel = _posix_relative(root, item.safe_path)
        except ValueError:
            continue
        if resolved_rel != item.rel and _is_secret_path(resolved_rel, cfg):
            _record_secret_inode(secret_inodes, item.entry_path, item.safe_path)
    return secret_inodes


def _should_text_read(
    item: _ScannableFile, root: Path, cfg: AppConfig, secret_inodes: set[int]
) -> bool:
    if not _allows_text_read(item.rel, cfg):
        return False
    if item.entry_path.is_symlink():
        return False
    try:
        resolved_rel = _posix_relative(root, item.safe_path)
    except ValueError:
        return False
    if _is_secret_path(resolved_rel, cfg):
        return False
    if not _O_NOFOLLOW:
        try:
            if not stat.S_ISREG(item.entry_path.lstat().st_mode):
                return False
        except OSError:
            return False
    try:
        if item.entry_path.stat().st_ino in secret_inodes:
            return False
    except OSError:
        return False
    return True


def _walk_ignored_secret_paths_and_inodes(
    root: Path,
    cfg: AppConfig,
    ignored_dir_roots: Sequence[Path],
) -> tuple[set[int], set[str]]:
    """Collect secret-class paths/inodes under ignored directory roots.

    ``ignored_dir_roots`` are directories the main scan pruned (including nested
    ignores such as ``apps/web/node_modules``). Bodies are never read.

    File visits are capped by ``max_secret_enum_files``.
    """
    secret_inodes: set[int] = set()
    secret_paths: set[str] = set()
    visited = 0
    budget = cfg.scan.max_secret_enum_files

    for ignored_root in ignored_dir_roots:
        for dirpath, _, filenames in os.walk(ignored_root, topdown=True):
            current = Path(dirpath)
            for name in filenames:
                entry = current / name
                try:
                    rel = _posix_relative(root, entry)
                except ValueError:
                    continue
                visited += 1
                if visited > budget:
                    raise GuardError(
                        McpErrorCode.MCP_READ_LIMIT_EXCEEDED,
                        "secret enumeration file limit exceeded",
                    )
                if not _is_secret_path(rel, cfg):
                    continue
                secret_paths.add(rel)
                try:
                    secret_inodes.add(entry.stat().st_ino)
                except OSError:
                    continue
    return secret_inodes, secret_paths


def scan_workspace(
    workspace_root: Path,
    *,
    policy: ScanPolicy | None = None,
    config: AppConfig | None = None,
) -> ScanResult:
    cfg = config or _app_config()
    scan_policy = policy or load_scan_policy()
    root = resolve_realpath(workspace_root)

    existing: set[str] = set()
    pattern_hits: dict[str, set[str]] = {}
    text_signal_paths: dict[str, set[str]] = {}
    scannable_files: list[_ScannableFile] = []
    ignored_dir_roots: list[Path] = []
    scannable_count = 0
    total_text_read = 0

    for dirpath, dirnames, filenames in os.walk(root, topdown=True):
        current = Path(dirpath)
        rel_dir = _posix_relative(root, current) if current != root else ""
        depth = 0 if not rel_dir else len(rel_dir.split("/"))
        if depth > cfg.scan.max_depth:
            raise GuardError(McpErrorCode.MCP_READ_LIMIT_EXCEEDED, "directory depth exceeded")

        pruned: list[str] = []
        for name in dirnames:
            rel = f"{rel_dir}/{name}".lstrip("/")
            if is_ignored(rel, scan_policy):
                # Queue for secret-filename enumeration (nested ignores included).
                ignored_dir_roots.append(current / name)
                continue
            pruned.append(name)
        dirnames[:] = pruned

        for name in filenames:
            rel = f"{rel_dir}/{name}".lstrip("/")
            if is_ignored(rel, scan_policy):
                continue

            scannable_count += 1
            if scannable_count > cfg.scan.max_scannable_files:
                raise GuardError(
                    McpErrorCode.MCP_READ_LIMIT_EXCEEDED, "scannable file limit exceeded"
                )

            entry_path = current / name
            safe_path = resolve_path_under_root(root, rel)
            existing.add(rel)
            scannable_files.append(
                _ScannableFile(rel=rel, entry_path=entry_path, safe_path=safe_path)
            )

            for pattern in cfg.secret_path_globs:
                if _matches_pattern(rel, pattern):
                    pattern_hits.setdefault(pattern, set()).add(rel)

    secret_inodes, ignored_secret_paths = _walk_ignored_secret_paths_and_inodes(
        root, cfg, ignored_dir_roots
    )
    secret_inodes.update(_collect_secret_inodes(root, scannable_files, cfg))
    for rel in ignored_secret_paths:
        existing.add(rel)
        for pattern in cfg.secret_path_globs:
            if _matches_pattern(rel, pattern):
                pattern_hits.setdefault(pattern, set()).add(rel)

    for item in scannable_files:
        if not _should_text_read(item, root, cfg, secret_inodes):
            continue
        read_size = min(cfg.scan.max_file_read_bytes, item.entry_path.stat().st_size)
        total_text_read += read_size
        if total_text_read > cfg.scan.max_total_text_read_bytes:
            raise GuardError(
                McpErrorCode.MCP_READ_LIMIT_EXCEEDED,
                "total text read limit exceeded",
            )
        snippet = _read_file_snippet(item.entry_path, cfg.scan.max_file_read_bytes)
        for signal_id in _detect_text_signals(snippet, cfg):
            text_signal_paths.setdefault(signal_id, set()).add(item.rel)

    frozen_pattern_hits = {key: frozenset(value) for key, value in pattern_hits.items()}
    frozen_text_hits = {key: frozenset(value) for key, value in text_signal_paths.items()}
    facts = WorkspaceFacts(
        workspace_root=str(workspace_root),
        workspace_root_realpath=str(root),
        existing_relative_paths=frozenset(existing),
        path_pattern_hits=frozen_pattern_hits,
        text_signal_hits=frozen_text_hits,
        scannable_file_count=scannable_count,
    )
    return ScanResult(facts=facts)
