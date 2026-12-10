"""Rules Pack loader and validation."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from cra_mcp._content_paths import content_root
from cra_mcp.config import AppConfig, load_config
from cra_mcp.contracts import McpFindingSeverity
from cra_mcp.errors import McpErrorCode, PackLoadError
from cra_mcp.pack.models import CheckDefinition, RulesPack

__all__ = ["load_rules_pack", "RulesPack", "CheckDefinition", "validate_summary_static"]

VALID_KINDS = frozenset(
    {"file_exists", "path_pattern", "text_signal", "manifest_signal", "composite"}
)

FORBIDDEN_SUMMARY_MARKERS = ("{{", "}}", "{line", "{match", "${", "<%")

_SUMMARY_MARKER_RE = re.compile(
    r"\{\{|\}\}|\{line|\{match|\$\{|<%",
)


def validate_summary_static(summary: str) -> None:
    if not summary or not summary.strip():
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, "summary must be non-empty")
    if _SUMMARY_MARKER_RE.search(summary):
        raise PackLoadError(
            McpErrorCode.MCP_PACK_INVALID,
            "summary contains forbidden template markers",
        )


def _app_config() -> AppConfig:
    loaded = load_config()
    app = loaded["app"]
    assert isinstance(app, AppConfig)
    return app


def _load_yaml(path: Path) -> Any:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, "invalid YAML") from exc


def _parse_severity(raw: str, *, check_id: str) -> McpFindingSeverity:
    try:
        return McpFindingSeverity(raw)
    except ValueError as exc:
        raise PackLoadError(
            McpErrorCode.MCP_PACK_INVALID,
            f"invalid severity for check {check_id}",
        ) from exc


def _validate_check_node(
    node: Mapping[str, Any],
    *,
    pack_root: Path,
    depth: int,
    seen_ids: set[str],
    config: AppConfig,
    track_id: bool = True,
) -> CheckDefinition:
    check_id = node.get("id")
    if not isinstance(check_id, str) or not check_id:
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, "check id required")

    if track_id:
        if check_id in seen_ids:
            raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, f"duplicate check id {check_id}")
        seen_ids.add(check_id)

    kind = node.get("kind")
    if kind not in VALID_KINDS:
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, f"unknown kind for {check_id}")

    summary = node.get("summary")
    if not isinstance(summary, str):
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, f"summary required for {check_id}")
    validate_summary_static(summary)

    severity = _parse_severity(str(node.get("severity", "info")), check_id=check_id)
    params = node.get("params") or {}
    if not isinstance(params, dict):
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, f"params must be mapping for {check_id}")

    if kind == "composite":
        if depth > config.pack.composite_max_depth:
            raise PackLoadError(
                McpErrorCode.MCP_PACK_INVALID,
                f"composite depth exceeds {config.pack.composite_max_depth}",
            )
        children = params.get("children")
        if not isinstance(children, list):
            raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, "composite children required")
        if len(children) > config.pack.composite_max_children:
            raise PackLoadError(
                McpErrorCode.MCP_PACK_INVALID,
                f"composite children exceed {config.pack.composite_max_children}",
            )
        for child in children:
            if not isinstance(child, dict):
                raise PackLoadError(
                    McpErrorCode.MCP_PACK_INVALID, "composite child must be mapping"
                )
            _validate_check_node(
                child,
                pack_root=pack_root,
                depth=depth + 1,
                seen_ids=seen_ids,
                config=config,
                track_id=False,
            )

    return CheckDefinition(
        id=check_id,
        severity=severity,
        summary=summary,
        kind=kind,
        params=params,
    )


def _resolve_pack_file(pack_root: Path, file_ref: str) -> Path:
    if file_ref.startswith("/") or ".." in Path(file_ref).parts:
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, f"invalid check file path {file_ref}")
    check_path = (pack_root / file_ref).resolve()
    try:
        check_path.relative_to(pack_root.resolve())
    except ValueError as exc:
        raise PackLoadError(
            McpErrorCode.MCP_PACK_INVALID,
            f"check file escapes pack root: {file_ref}",
        ) from exc
    return check_path


def _load_check_entry(
    entry: Mapping[str, Any],
    *,
    pack_root: Path,
    seen_ids: set[str],
    config: AppConfig,
) -> CheckDefinition:
    check_id = entry.get("id")
    if not isinstance(check_id, str) or not check_id:
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, "manifest check id required")

    file_ref = entry.get("file")
    if file_ref is not None:
        if not isinstance(file_ref, str):
            raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, "check file must be string")
        check_path = _resolve_pack_file(pack_root, file_ref)
        if not check_path.is_file():
            raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, f"missing check file {file_ref}")
        node = _load_yaml(check_path)
        if not isinstance(node, dict):
            raise PackLoadError(
                McpErrorCode.MCP_PACK_INVALID, f"check file must be mapping: {file_ref}"
            )
        node = dict(node)
        node.setdefault("id", check_id)
    else:
        node = dict(entry)

    return _validate_check_node(
        node,
        pack_root=pack_root,
        depth=1,
        seen_ids=seen_ids,
        config=config,
    )


def load_rules_pack(content_root_path: Path | None = None) -> RulesPack:
    root = content_root_path or content_root()
    pack_root = root / "rules_pack"
    manifest_path = pack_root / "manifest.yaml"
    if not manifest_path.is_file():
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, "manifest.yaml missing")

    manifest = _load_yaml(manifest_path)
    if not isinstance(manifest, dict):
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, "manifest must be a mapping")

    pack_version = manifest.get("pack_version")
    schema_version = manifest.get("schema_version")
    checks_raw = manifest.get("checks")
    if not isinstance(pack_version, str) or not pack_version:
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, "pack_version required")
    if not isinstance(schema_version, int):
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, "schema_version required")
    if not isinstance(checks_raw, list) or len(checks_raw) < 1:
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, "checks list required")

    config = _app_config()
    seen_ids: set[str] = set()
    checks: list[CheckDefinition] = []
    for entry in checks_raw:
        if not isinstance(entry, dict):
            raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, "check entry must be mapping")
        checks.append(
            _load_check_entry(entry, pack_root=pack_root, seen_ids=seen_ids, config=config)
        )

    return RulesPack(
        pack_version=pack_version,
        schema_version=schema_version,
        checks=tuple(checks),
    )
