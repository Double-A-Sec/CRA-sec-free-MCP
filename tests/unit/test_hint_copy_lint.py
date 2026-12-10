from pathlib import Path

from cra_mcp.journey import FORBIDDEN_PHRASES


def _collect_texts() -> list[tuple[str, str]]:
    texts: list[tuple[str, str]] = []
    hints_dir = Path(__file__).resolve().parents[2] / "content" / "journey_hints"
    for yaml_file in hints_dir.glob("*.yaml"):
        texts.append((str(yaml_file), yaml_file.read_text(encoding="utf-8")))
    readme = Path(__file__).resolve().parents[2] / "README.md"
    if readme.is_file():
        texts.append((str(readme), readme.read_text(encoding="utf-8")))
    return texts


def test_no_forbidden_phrases_in_content():
    for path, content in _collect_texts():
        lower = content.lower()
        for phrase in FORBIDDEN_PHRASES:
            assert phrase not in lower, f"'{phrase}' found in {path}"
