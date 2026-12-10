"""Scanner branch coverage for limits and edge-case helpers."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from cra_mcp.config import AppConfig, PackConfig, ScanConfig, TelemetryConfig
from cra_mcp.errors import GuardError, McpErrorCode
from cra_mcp.pack.scan_policy import ScanPolicy
from cra_mcp.workspace import scanner as scanner_mod
from cra_mcp.workspace.scanner import (
    _allows_text_read,
    _collect_secret_inodes,
    _is_secret_path,
    _matches_pattern,
    _read_file_snippet,
    _record_secret_inode,
    _ScannableFile,
    _should_text_read,
    _walk_ignored_secret_paths_and_inodes,
    scan_workspace,
)


def _cfg(**scan_kwargs) -> AppConfig:
    return AppConfig(
        scan=ScanConfig(**scan_kwargs),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
        text_signal_extensions=(".txt",),
    )


def test_text_signal_extension_allows_read() -> None:
    cfg = _cfg()
    assert _allows_text_read("notes.txt", cfg) is True
    assert _allows_text_read("notes.py", cfg) is False


def test_allows_text_read_rejects_secret_paths() -> None:
    cfg = _cfg()
    assert _allows_text_read(".env", cfg) is False
    assert _allows_text_read("secrets/.env", cfg) is False
    assert _allows_text_read("vendor/.env/config", cfg) is False


def test_matches_pattern_is_case_sensitive() -> None:
    assert _matches_pattern("Docs/FOO.PEM", "**/*.pem") is False
    assert _matches_pattern("Docs/foo.pem", "**/*.pem") is True
    assert _matches_pattern("foo/.ENV", "**/.env") is False
    assert _matches_pattern("foo/.env", "**/.env") is True


def test_is_secret_path_case_core_and_split() -> None:
    cfg = _cfg()
    # Glob match is case-sensitive.
    assert _is_secret_path("Docs/FOO.PEM", cfg) is False
    assert _is_secret_path("Docs/foo.pem", cfg) is True
    # Core segment match after strip("*") / strip("/") — not glob-only.
    assert _is_secret_path("vendor/.env/config", cfg) is True
    assert _is_secret_path("vendor/not-secret/config", cfg) is False


def test_read_file_snippet_decodes_utf8(tmp_path: Path) -> None:
    path = tmp_path / "README.md"
    path.write_bytes("café".encode() + b"\xff")
    # errors="ignore" drops invalid bytes; encoding must be utf-8.
    assert _read_file_snippet(path, max_bytes=64) == "café"


def test_record_secret_inode_swallows_oserror(tmp_path: Path) -> None:
    secret_inodes: set[int] = set()
    bad = MagicMock()
    bad.stat.side_effect = OSError("gone")
    good = tmp_path / "file"
    good.write_text("x", encoding="utf-8")
    _record_secret_inode(secret_inodes, bad, good)
    assert good.stat().st_ino in secret_inodes


def test_collect_secret_inodes_skips_unrelated_safe_path(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside.env"
    outside.write_text("x=1\n", encoding="utf-8")
    entry = root / ".env"
    entry.write_text("x=1\n", encoding="utf-8")
    files = [
        _ScannableFile(rel=".env", entry_path=entry, safe_path=outside),
    ]
    inodes = _collect_secret_inodes(root, files, _cfg())
    assert entry.stat().st_ino in inodes


def test_should_text_read_rejects_secret_resolved_and_oserror(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    readme = root / "README.md"
    readme.write_text("hello", encoding="utf-8")
    cfg = _cfg()

    # resolved path looks secret
    secretish = root / ".env"
    secretish.write_text("x=1\n", encoding="utf-8")
    item = _ScannableFile(rel="README.md", entry_path=readme, safe_path=secretish)
    assert _should_text_read(item, root, cfg, set()) is False

    # safe_path outside root → ValueError → False
    outside = tmp_path / "outside"
    outside.write_text("x", encoding="utf-8")
    item2 = _ScannableFile(rel="README.md", entry_path=readme, safe_path=outside)
    assert _should_text_read(item2, root, cfg, set()) is False

    # inode lookup OSError → False
    boom = MagicMock()
    boom.is_symlink.return_value = False
    boom.stat.side_effect = OSError("stat failed")
    item3 = _ScannableFile(rel="README.md", entry_path=boom, safe_path=readme)
    assert _should_text_read(item3, root, cfg, set()) is False


def test_should_text_read_without_nofollow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import stat as stat_mod

    root = tmp_path / "root"
    root.mkdir()
    readme = root / "README.md"
    readme.write_text("hello", encoding="utf-8")
    monkeypatch.setattr(scanner_mod, "_O_NOFOLLOW", 0)
    item = _ScannableFile(rel="README.md", entry_path=readme, safe_path=readme)
    assert _should_text_read(item, root, _cfg(), set()) is True

    boom = MagicMock()
    boom.is_symlink.return_value = False
    boom.lstat.side_effect = OSError("lstat failed")
    item2 = _ScannableFile(rel="README.md", entry_path=boom, safe_path=readme)
    assert _should_text_read(item2, root, _cfg(), set()) is False

    nonreg = MagicMock()
    nonreg.is_symlink.return_value = False
    nonreg.lstat.return_value = MagicMock(st_mode=stat_mod.S_IFDIR)
    item3 = _ScannableFile(rel="README.md", entry_path=nonreg, safe_path=readme)
    assert _should_text_read(item3, root, _cfg(), set()) is False


def test_walk_ignored_secrets_skips_bad_relative_and_oserror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    ignored = root / "node_modules"
    ignored.mkdir()
    secret = ignored / ".env"
    secret.write_text("x=1\n", encoding="utf-8")

    real_relative = scanner_mod._posix_relative

    def flaky_relative(r: Path, entry: Path) -> str:
        if entry.name == ".env":
            raise ValueError("escape")
        return real_relative(r, entry)

    monkeypatch.setattr(scanner_mod, "_posix_relative", flaky_relative)
    inodes, paths = _walk_ignored_secret_paths_and_inodes(root, _cfg(), [ignored])
    assert paths == set()
    assert inodes == set()

    monkeypatch.setattr(scanner_mod, "_posix_relative", real_relative)

    def boom_stat(self, *args, **kwargs):
        raise OSError("stat failed")

    monkeypatch.setattr(Path, "stat", boom_stat)
    inodes2, paths2 = _walk_ignored_secret_paths_and_inodes(root, _cfg(), [ignored])
    assert ".env" in {Path(p).name for p in paths2} or "node_modules/.env" in paths2
    assert inodes2 == set()


def test_max_depth_exceeded(tmp_path: Path) -> None:
    repo = tmp_path / "deep"
    current = repo
    for _ in range(4):
        current = current / "d"
    current.mkdir(parents=True)
    (current / "README.md").write_text("x", encoding="utf-8")
    with pytest.raises(GuardError) as exc:
        scan_workspace(repo, config=_cfg(max_depth=2))
    assert exc.value.code == McpErrorCode.MCP_READ_LIMIT_EXCEEDED
    assert "depth" in str(exc.value)


def test_ignored_file_skipped(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("ok", encoding="utf-8")
    (repo / "skip.me").write_text("secret", encoding="utf-8")
    policy = ScanPolicy(version="test", ignore_globs=("skip.me",))
    facts = scan_workspace(repo, policy=policy, config=_cfg()).facts
    assert "README.md" in facts.existing_relative_paths
    assert "skip.me" not in facts.existing_relative_paths


def test_total_text_read_limit_exceeded(tmp_path: Path) -> None:
    repo = tmp_path / "big"
    repo.mkdir()
    (repo / "README.md").write_text("x" * 200, encoding="utf-8")
    (repo / "LICENSE").write_text("y" * 200, encoding="utf-8")
    with pytest.raises(GuardError) as exc:
        scan_workspace(
            repo,
            config=_cfg(max_file_read_bytes=150, max_total_text_read_bytes=200),
        )
    assert exc.value.code == McpErrorCode.MCP_READ_LIMIT_EXCEEDED
    assert "total text read" in str(exc.value)


def test_symlink_not_text_read(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    target = repo / "README.md"
    target.write_text("Security Contact: security@example.com\n", encoding="utf-8")
    link = repo / "SECURITY.md"
    link.symlink_to(target)
    facts = scan_workspace(repo, config=_cfg()).facts
    # Symlink itself should not contribute text signal hits via the link path.
    hits = facts.text_signal_hits.get("security_contact", frozenset())
    assert "SECURITY.md" not in hits


def test_read_file_snippet_opens_with_o_nofollow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """flags |= O_NOFOLLOW must keep O_RDONLY bits (not &= / replace)."""
    path = tmp_path / "README.md"
    path.write_text("hello", encoding="utf-8")
    monkeypatch.setattr(scanner_mod, "_O_RDONLY", 0o100)
    monkeypatch.setattr(scanner_mod, "_O_NOFOLLOW", 0o200)
    opened: dict[str, int] = {}

    def fake_open(entry_path, flags, *args, **kwargs):
        opened["flags"] = flags
        return 99

    monkeypatch.setattr(scanner_mod.os, "open", fake_open)
    monkeypatch.setattr(scanner_mod.os, "read", lambda fd, n: b"hello")
    monkeypatch.setattr(scanner_mod.os, "close", lambda fd: None)

    assert _read_file_snippet(path, max_bytes=16) == "hello"
    assert opened["flags"] & 0o100  # O_RDONLY preserved
    assert opened["flags"] & 0o200  # O_NOFOLLOW applied via |=


def test_collect_secret_inodes_continues_after_valueerror(tmp_path: Path) -> None:
    """ValueError on one item must continue (not break) so later secrets are kept."""
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.write_text("x", encoding="utf-8")
    bad_entry = root / "README.md"
    bad_entry.write_text("ok", encoding="utf-8")
    secret = root / ".env"
    secret.write_text("SECRET=1\n", encoding="utf-8")
    files = [
        _ScannableFile(rel="README.md", entry_path=bad_entry, safe_path=outside),
        _ScannableFile(rel=".env", entry_path=secret, safe_path=secret),
    ]
    inodes = _collect_secret_inodes(root, files, _cfg())
    assert secret.stat().st_ino in inodes


def test_walk_ignored_secrets_continues_after_valueerror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Bad relative for one file must continue (not break) past the rest."""
    root = tmp_path / "root"
    root.mkdir()
    ignored = root / "node_modules"
    ignored.mkdir()
    (ignored / "noise.txt").write_text("x", encoding="utf-8")
    secret = ignored / ".env"
    secret.write_text("x=1\n", encoding="utf-8")

    real_relative = scanner_mod._posix_relative

    def flaky_relative(r: Path, entry: Path) -> str:
        if entry.name == "noise.txt":
            raise ValueError("escape")
        return real_relative(r, entry)

    monkeypatch.setattr(scanner_mod, "_posix_relative", flaky_relative)
    inodes, paths = _walk_ignored_secret_paths_and_inodes(root, _cfg(), [ignored])
    assert "node_modules/.env" in paths
    assert secret.stat().st_ino in inodes


def _walk_with_first(monkeypatch: pytest.MonkeyPatch, first: str) -> None:
    """os.walk lists files in filesystem order; put `first` ahead of its neighbours."""
    real_walk = scanner_mod.os.walk

    def ordered_walk(top, *args, **kwargs):
        for dirpath, dirnames, filenames in real_walk(top, *args, **kwargs):
            filenames.sort(key=lambda name: (name != first, name))
            yield dirpath, dirnames, filenames

    monkeypatch.setattr(scanner_mod.os, "walk", ordered_walk)


def test_an_ignored_file_listed_first_leaves_its_neighbours_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("ok", encoding="utf-8")
    (repo / "skip.me").write_text("secret", encoding="utf-8")
    _walk_with_first(monkeypatch, "skip.me")
    policy = ScanPolicy(version="test", ignore_globs=("skip.me",))
    facts = scan_workspace(repo, policy=policy, config=_cfg()).facts
    assert sorted(facts.existing_relative_paths) == ["README.md"]


def test_an_unresolvable_ignored_file_listed_first_leaves_the_secret_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    ignored = root / "node_modules"
    ignored.mkdir(parents=True)
    (ignored / "noise.txt").write_text("x", encoding="utf-8")
    (ignored / ".env").write_text("x=1\n", encoding="utf-8")
    real_relative = scanner_mod._posix_relative

    def unresolvable_noise(r: Path, entry: Path) -> str:
        if entry.name == "noise.txt":
            raise ValueError("escape")
        return real_relative(r, entry)

    monkeypatch.setattr(scanner_mod, "_posix_relative", unresolvable_noise)
    _walk_with_first(monkeypatch, "noise.txt")
    _, paths = _walk_ignored_secret_paths_and_inodes(root, _cfg(), [ignored])
    assert paths == {"node_modules/.env"}
