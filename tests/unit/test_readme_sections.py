from pathlib import Path

REQUIRED_SECTIONS = [
    "Workspace trust",
    "confirm",
    "Prompt injection",
    "Local data directory",
    "CRA_MCP_DATA_DIR",
    "Journey hints",
    "verbatim_preferred",
    "FOSS",
    "cra-mcp",
]


def test_readme_has_required_sections():
    readme = Path(__file__).resolve().parents[2] / "README.md"
    content = readme.read_text(encoding="utf-8")
    for keyword in REQUIRED_SECTIONS:
        assert keyword in content, f"README missing required content: {keyword}"
