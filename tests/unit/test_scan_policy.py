from pathlib import Path

import pytest
import yaml

from cra_mcp.errors import McpErrorCode, PackLoadError
from cra_mcp.pack.scan_policy import ScanPolicy, is_ignored, load_scan_policy


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("vendor/node_modules/pkg/index.js", True),
        ("src/foo/node_modules/bar", True),
        (".git/config", True),
        ("src/cra_mcp/config.py", False),
        ("README.md", False),
    ],
)
def test_scan_policy_globs(path: str, expected: bool) -> None:
    policy = load_scan_policy()
    assert is_ignored(path, policy) is expected


def test_scan_policy_version() -> None:
    policy = load_scan_policy()
    assert policy.version == "2026.08.0"
    assert "**/node_modules/**" in policy.ignore_globs
    assert ".git/**" in policy.ignore_globs


def test_scan_policy_missing_file(tmp_path: Path) -> None:
    with pytest.raises(PackLoadError) as exc:
        load_scan_policy(tmp_path)
    assert exc.value.code == McpErrorCode.MCP_PACK_INVALID
    assert "missing" in str(exc.value)


def test_scan_policy_must_be_mapping(tmp_path: Path) -> None:
    (tmp_path / "scan_policy.yaml").write_text("- not-a-mapping\n", encoding="utf-8")
    with pytest.raises(PackLoadError) as exc:
        load_scan_policy(tmp_path)
    assert "mapping" in str(exc.value)


def test_scan_policy_version_required(tmp_path: Path) -> None:
    (tmp_path / "scan_policy.yaml").write_text(
        yaml.dump({"ignore_globs": [".git/**"]}), encoding="utf-8"
    )
    with pytest.raises(PackLoadError) as exc:
        load_scan_policy(tmp_path)
    assert "scan_policy_version required" in str(exc.value)


def test_scan_policy_ignore_globs_required(tmp_path: Path) -> None:
    (tmp_path / "scan_policy.yaml").write_text(
        yaml.dump({"scan_policy_version": "2099.01.0", "ignore_globs": []}),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_scan_policy(tmp_path)
    assert "ignore_globs required" in str(exc.value)


def test_is_ignored_prefix_core_startswith() -> None:
    """Multi-segment core without wildcards hits startswith, not path parts."""
    policy = ScanPolicy(version="t", ignore_globs=("src/vendor",))
    assert is_ignored("src/vendor/lib.py", policy) is True
    assert is_ignored("src/other/lib.py", policy) is False
