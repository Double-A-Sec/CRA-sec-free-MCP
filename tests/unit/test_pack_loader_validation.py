"""Additional pack loader validation branches."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from cra_mcp.errors import McpErrorCode, PackLoadError
from cra_mcp.pack.loader import load_rules_pack, validate_summary_static


def _write_pack(
    tmp_path: Path,
    *,
    manifest: dict | None = None,
    checks: dict[str, dict] | None = None,
    manifest_raw: str | None = None,
) -> Path:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    checks_dir = pack_root / "checks"
    checks_dir.mkdir(parents=True)
    check_entries = []
    for name, body in (checks or {}).items():
        (checks_dir / name).write_text(yaml.dump(body), encoding="utf-8")
        check_entries.append({"id": body.get("id", name), "file": f"checks/{name}"})
    if manifest_raw is not None:
        (pack_root / "manifest.yaml").write_text(manifest_raw, encoding="utf-8")
    else:
        payload = manifest or {
            "pack_version": "2099.01.0",
            "schema_version": 1,
            "checks": check_entries,
        }
        (pack_root / "manifest.yaml").write_text(yaml.dump(payload), encoding="utf-8")
    return root


def test_empty_summary_rejected() -> None:
    with pytest.raises(PackLoadError) as exc:
        validate_summary_static("   ")
    assert exc.value.code == McpErrorCode.MCP_PACK_INVALID
    assert exc.value.message == "summary must be non-empty"


def test_forbidden_marker_summary_message_exact() -> None:
    with pytest.raises(PackLoadError) as exc:
        validate_summary_static("has {match} marker")
    assert exc.value.code == McpErrorCode.MCP_PACK_INVALID
    assert exc.value.message == "summary contains forbidden template markers"


def test_invalid_yaml_rejected(tmp_path: Path) -> None:
    root = _write_pack(tmp_path, manifest_raw=":\n  - bad")
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "invalid YAML" in str(exc.value)


def test_invalid_severity_rejected(tmp_path: Path) -> None:
    root = _write_pack(
        tmp_path,
        checks={
            "bad.yaml": {
                "id": "bad.sev",
                "severity": "extreme",
                "summary": "Bad severity",
                "kind": "file_exists",
                "params": {"relative_path": "A.md"},
            }
        },
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "invalid severity" in str(exc.value)


def test_missing_check_id_and_summary(tmp_path: Path) -> None:
    root = _write_pack(
        tmp_path,
        checks={
            "noid.yaml": {
                "severity": "info",
                "summary": "No id",
                "kind": "file_exists",
                "params": {"relative_path": "A.md"},
            }
        },
    )
    # Manifest supplies id; override file without summary string type.
    pack_root = root / "rules_pack"
    (pack_root / "checks" / "nosum.yaml").write_text(
        yaml.dump(
            {
                "id": "nosum",
                "severity": "info",
                "summary": 123,
                "kind": "file_exists",
                "params": {"relative_path": "A.md"},
            }
        ),
        encoding="utf-8",
    )
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "2099.01.0",
                "schema_version": 1,
                "checks": [{"id": "nosum", "file": "checks/nosum.yaml"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "summary required" in str(exc.value)


def test_params_must_be_mapping(tmp_path: Path) -> None:
    root = _write_pack(
        tmp_path,
        checks={
            "params.yaml": {
                "id": "bad.params",
                "severity": "info",
                "summary": "Params not mapping",
                "kind": "file_exists",
                "params": ["nope"],
            }
        },
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "params must be mapping" in str(exc.value)


def test_composite_children_required_and_must_be_mapping(tmp_path: Path) -> None:
    root = _write_pack(
        tmp_path,
        checks={
            "comp.yaml": {
                "id": "bad.comp",
                "severity": "info",
                "summary": "No children",
                "kind": "composite",
                "params": {"operator": "and"},
            }
        },
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "composite children required" in str(exc.value)

    root2 = tmp_path / "content2"
    pack_root = root2 / "rules_pack"
    checks_dir = pack_root / "checks"
    checks_dir.mkdir(parents=True)
    (checks_dir / "comp.yaml").write_text(
        yaml.dump(
            {
                "id": "bad.child",
                "severity": "info",
                "summary": "Bad child type",
                "kind": "composite",
                "params": {"operator": "and", "children": ["not-a-mapping"]},
            }
        ),
        encoding="utf-8",
    )
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "2099.01.0",
                "schema_version": 1,
                "checks": [{"id": "bad.child", "file": "checks/comp.yaml"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root2)
    assert "composite child must be mapping" in str(exc.value)


def test_absolute_check_file_rejected(tmp_path: Path) -> None:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    pack_root.mkdir(parents=True)
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "2099.01.0",
                "schema_version": 1,
                "checks": [{"id": "abs", "file": "/tmp/evil.yaml"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "invalid check file path" in str(exc.value)


def test_missing_check_file_and_non_mapping(tmp_path: Path) -> None:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    checks_dir = pack_root / "checks"
    checks_dir.mkdir(parents=True)
    (checks_dir / "list.yaml").write_text(yaml.dump(["not", "a", "mapping"]), encoding="utf-8")
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "2099.01.0",
                "schema_version": 1,
                "checks": [
                    {"id": "missing", "file": "checks/nope.yaml"},
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "missing check file" in str(exc.value)

    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "2099.01.0",
                "schema_version": 1,
                "checks": [{"id": "list", "file": "checks/list.yaml"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "check file must be mapping" in str(exc.value)


def test_inline_check_entry_without_file(tmp_path: Path) -> None:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    pack_root.mkdir(parents=True)
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "2099.01.0",
                "schema_version": 1,
                "checks": [
                    {
                        "id": "inline.check",
                        "severity": "info",
                        "summary": "Inline check",
                        "kind": "file_exists",
                        "params": {"relative_path": "README.md"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    pack = load_rules_pack(root)
    assert pack.get_check("inline.check") is not None


def test_manifest_shape_errors(tmp_path: Path) -> None:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    pack_root.mkdir(parents=True)

    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "manifest.yaml missing" in str(exc.value)

    (pack_root / "manifest.yaml").write_text(yaml.dump(["not-a-mapping"]), encoding="utf-8")
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "manifest must be a mapping" in str(exc.value)

    (pack_root / "manifest.yaml").write_text(
        yaml.dump({"schema_version": 1, "checks": [{"id": "x"}]}), encoding="utf-8"
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "pack_version required" in str(exc.value)

    (pack_root / "manifest.yaml").write_text(
        yaml.dump({"pack_version": "1", "checks": [{"id": "x"}]}), encoding="utf-8"
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "schema_version required" in str(exc.value)

    (pack_root / "manifest.yaml").write_text(
        yaml.dump({"pack_version": "1", "schema_version": 1, "checks": []}), encoding="utf-8"
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "checks list required" in str(exc.value)

    (pack_root / "manifest.yaml").write_text(
        yaml.dump({"pack_version": "1", "schema_version": 1, "checks": ["bad"]}),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "check entry must be mapping" in str(exc.value)


def test_empty_check_id_in_composite_child(tmp_path: Path) -> None:
    root = _write_pack(
        tmp_path,
        checks={
            "comp.yaml": {
                "id": "parent.comp",
                "severity": "info",
                "summary": "Parent",
                "kind": "composite",
                "params": {
                    "operator": "and",
                    "children": [
                        {
                            "id": "",
                            "severity": "info",
                            "summary": "Empty id",
                            "kind": "file_exists",
                            "params": {"relative_path": "A.md"},
                        }
                    ],
                },
            }
        },
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "check id required" in str(exc.value)


def test_composite_depth_exceeded_via_nested_children(tmp_path: Path, monkeypatch) -> None:
    import cra_mcp.pack.loader as loader_mod
    from cra_mcp.config import AppConfig, PackConfig, ScanConfig, TelemetryConfig

    monkeypatch.setattr(
        loader_mod,
        "_app_config",
        lambda: AppConfig(
            scan=ScanConfig(),
            pack=PackConfig(composite_max_depth=1),
            telemetry=TelemetryConfig(),
        ),
    )
    root = _write_pack(
        tmp_path,
        checks={
            "deep.yaml": {
                "id": "deep",
                "severity": "info",
                "summary": "Deep",
                "kind": "composite",
                "params": {
                    "operator": "and",
                    "children": [
                        {
                            "id": "mid",
                            "severity": "info",
                            "summary": "Mid",
                            "kind": "composite",
                            "params": {
                                "operator": "and",
                                "children": [
                                    {
                                        "id": "leaf",
                                        "severity": "info",
                                        "summary": "Leaf",
                                        "kind": "file_exists",
                                        "params": {"relative_path": "A.md"},
                                    }
                                ],
                            },
                        }
                    ],
                },
            }
        },
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "composite depth exceeds" in str(exc.value)


def test_symlink_escape_pack_root_rejected(tmp_path: Path) -> None:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    checks_dir = pack_root / "checks"
    checks_dir.mkdir(parents=True)
    outside = tmp_path / "outside.yaml"
    outside.write_text(
        yaml.dump(
            {
                "id": "evil",
                "severity": "info",
                "summary": "Outside",
                "kind": "file_exists",
                "params": {"relative_path": "A.md"},
            }
        ),
        encoding="utf-8",
    )
    link = checks_dir / "evil.yaml"
    link.symlink_to(outside)
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "2099.01.0",
                "schema_version": 1,
                "checks": [{"id": "evil", "file": "checks/evil.yaml"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "escapes pack root" in str(exc.value)


def test_manifest_check_id_required_and_file_must_be_string(tmp_path: Path) -> None:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    pack_root.mkdir(parents=True)
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "1",
                "schema_version": 1,
                "checks": [{"file": "checks/x.yaml"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "manifest check id required" in str(exc.value)

    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "1",
                "schema_version": 1,
                "checks": [{"id": "x", "file": 123}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "check file must be string" in str(exc.value)


def test_check_file_inherits_manifest_id_via_setdefault(tmp_path: Path) -> None:
    """Manifest id fills missing file id via setdefault("id", ...) — not "ID"/None."""
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    checks_dir = pack_root / "checks"
    checks_dir.mkdir(parents=True)
    (checks_dir / "orphan.yaml").write_text(
        yaml.dump(
            {
                # deliberately no "id" — must come from manifest entry
                "severity": "info",
                "summary": "Inherited id check",
                "kind": "file_exists",
                "params": {"relative_path": "A.md"},
            }
        ),
        encoding="utf-8",
    )
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "2099.01.0",
                "schema_version": 1,
                "checks": [{"id": "inherited.check.id", "file": "checks/orphan.yaml"}],
            }
        ),
        encoding="utf-8",
    )
    pack = load_rules_pack(root)
    assert pack.get_check("inherited.check.id") is not None
    assert "inherited.check.id" in pack.list_check_ids()
