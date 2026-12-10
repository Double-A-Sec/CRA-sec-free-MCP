from pathlib import Path

import pytest
import yaml

from cra_mcp.errors import McpErrorCode, PackLoadError
from cra_mcp.pack.loader import load_rules_pack, validate_summary_static


def test_load_bundled_pack(mcp_content_root: Path) -> None:
    pack = load_rules_pack(mcp_content_root)
    assert pack.pack_version == "2026.09.0"
    assert "cra.contact.security_md" in pack.list_check_ids()
    assert pack.get_check("cra.contact.security_md") is not None
    assert "cra.sbom.any_present" in pack.list_check_ids()


def test_invalid_template_summary_rejected(tmp_path: Path) -> None:
    fixture = Path(__file__).resolve().parents[1] / "fixtures/pack_invalid_template"
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(fixture)
    assert exc.value.code == McpErrorCode.MCP_PACK_INVALID


def test_composite_depth_boundary(tmp_path: Path) -> None:
    fixture = Path(__file__).resolve().parents[1] / "fixtures/pack_invalid_depth"
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(fixture)
    assert exc.value.code == McpErrorCode.MCP_PACK_INVALID


def test_composite_children_boundary(tmp_path: Path) -> None:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    checks_dir = pack_root / "checks"
    checks_dir.mkdir(parents=True)
    children = []
    for index in range(33):
        child_path = checks_dir / f"child_{index}.yaml"
        child_path.write_text(
            yaml.dump(
                {
                    "id": f"child.{index}",
                    "severity": "info",
                    "summary": f"Child {index}",
                    "kind": "file_exists",
                    "params": {"relative_path": f"FILE_{index}.md"},
                }
            ),
            encoding="utf-8",
        )
        children.append(
            {
                "id": f"child.{index}",
                "severity": "info",
                "summary": f"Child {index}",
                "kind": "file_exists",
                "params": {"relative_path": f"FILE_{index}.md"},
            }
        )
    (checks_dir / "wide.composite.yaml").write_text(
        yaml.dump(
            {
                "id": "wide.composite",
                "severity": "info",
                "summary": "Too many children",
                "kind": "composite",
                "params": {"operator": "and", "children": children},
            }
        ),
        encoding="utf-8",
    )
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "2099.03.0",
                "schema_version": 1,
                "checks": [{"id": "wide.composite", "file": "checks/wide.composite.yaml"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.code == McpErrorCode.MCP_PACK_INVALID


def test_unknown_kind_rejected(tmp_path: Path) -> None:
    root = _write_min_pack(
        tmp_path,
        check={
            "id": "bad.kind",
            "severity": "info",
            "summary": "Bad kind",
            "kind": "unknown_kind",
            "params": {},
        },
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.code == McpErrorCode.MCP_PACK_INVALID


def test_duplicate_check_id_rejected(tmp_path: Path) -> None:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    checks_dir = pack_root / "checks"
    checks_dir.mkdir(parents=True)
    check_yaml = {
        "id": "dup.check",
        "severity": "info",
        "summary": "Duplicate",
        "kind": "file_exists",
        "params": {"relative_path": "A.md"},
    }
    (checks_dir / "a.yaml").write_text(yaml.dump(check_yaml), encoding="utf-8")
    (checks_dir / "b.yaml").write_text(yaml.dump(check_yaml), encoding="utf-8")
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "2099.04.0",
                "schema_version": 1,
                "checks": [
                    {"id": "dup.check", "file": "checks/a.yaml"},
                    {"id": "dup.check", "file": "checks/b.yaml"},
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError):
        load_rules_pack(root)


def test_validate_summary_static() -> None:
    validate_summary_static("Static summary")
    with pytest.raises(PackLoadError) as exc:
        validate_summary_static("Bad {{token}}")
    assert exc.value.message == "summary contains forbidden template markers"


def test_validate_summary_static_empty_message_exact() -> None:
    with pytest.raises(PackLoadError) as exc:
        validate_summary_static("   ")
    assert exc.value.code == McpErrorCode.MCP_PACK_INVALID
    assert exc.value.message == "summary must be non-empty"


def test_validate_summary_static_marker_message_exact() -> None:
    with pytest.raises(PackLoadError) as exc:
        validate_summary_static("Bad {{token}}")
    assert exc.value.code == McpErrorCode.MCP_PACK_INVALID
    assert exc.value.message == "summary contains forbidden template markers"


def test_manifest_path_traversal_rejected(tmp_path: Path) -> None:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    outside = tmp_path / "outside.yaml"
    outside.write_text(
        yaml.dump(
            {
                "id": "evil.check",
                "severity": "info",
                "summary": "Outside pack",
                "kind": "file_exists",
                "params": {"relative_path": "README.md"},
            }
        ),
        encoding="utf-8",
    )
    pack_root.mkdir(parents=True)
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "2099.06.0",
                "schema_version": 1,
                "checks": [{"id": "evil.check", "file": "../outside.yaml"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.code == McpErrorCode.MCP_PACK_INVALID


def _write_min_pack(tmp_path: Path, *, check: dict) -> Path:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    checks_dir = pack_root / "checks"
    checks_dir.mkdir(parents=True)
    (checks_dir / "check.yaml").write_text(yaml.dump(check), encoding="utf-8")
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "2099.05.0",
                "schema_version": 1,
                "checks": [{"id": check["id"], "file": "checks/check.yaml"}],
            }
        ),
        encoding="utf-8",
    )
    return root
