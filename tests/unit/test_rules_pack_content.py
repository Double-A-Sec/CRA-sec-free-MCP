from pathlib import Path

import yaml

from cra_mcp.pack.loader import FORBIDDEN_SUMMARY_MARKERS, load_rules_pack


def test_manifest_minimum_checks(mcp_content_root: Path) -> None:
    pack = load_rules_pack(mcp_content_root)
    assert len(pack.checks) >= 3
    assert pack.pack_version == "2026.09.0"
    assert pack.schema_version == 1


def test_comprehensive_pack_has_at_least_twenty_five_checks(mcp_content_root: Path) -> None:
    pack = load_rules_pack(mcp_content_root)
    assert len(pack.checks) >= 25


def test_summaries_are_static(mcp_content_root: Path) -> None:
    pack = load_rules_pack(mcp_content_root)
    for check in pack.checks:
        for marker in FORBIDDEN_SUMMARY_MARKERS:
            assert marker not in check.summary


def test_manifest_lists_check_files(mcp_content_root: Path) -> None:
    manifest = yaml.safe_load((mcp_content_root / "rules_pack/manifest.yaml").read_text())
    for entry in manifest["checks"]:
        rel = entry["file"]
        path = mcp_content_root / "rules_pack" / rel
        assert path.is_file()
        data = yaml.safe_load(path.read_text())
        for key in ("id", "severity", "summary", "kind", "params"):
            assert key in data


def test_catalog_subset_xref_lists_themes(mcp_content_root: Path) -> None:
    xref_path = mcp_content_root / "rules_pack" / "catalog_subset" / "requirement_xref.yaml"
    assert xref_path.is_file()
    xref = yaml.safe_load(xref_path.read_text(encoding="utf-8"))
    pack = load_rules_pack(mcp_content_root)
    check_ids = set(pack.list_check_ids())
    assert xref["pack_version"] == pack.pack_version
    assert len(xref["themes"]) >= 5
    for theme in xref["themes"]:
        for check_id in theme["check_ids"]:
            assert check_id in check_ids
