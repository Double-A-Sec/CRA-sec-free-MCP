from pathlib import Path

import pytest
import yaml

from cra_mcp.journey import MAX_BODY_LENGTH, JourneyHint, _validate_hint


def test_production_body_within_limit():
    hint_path = (
        Path(__file__).resolve().parents[2]
        / "content"
        / "journey_hints"
        / "early_vs_formal_compliance.yaml"
    )
    raw = yaml.safe_load(hint_path.read_text(encoding="utf-8"))
    assert len(raw["body"]) <= MAX_BODY_LENGTH


def test_321_char_body_rejected():
    hint = JourneyHint(
        id="test",
        kind="informational",
        title="Test",
        body="x" * 321,
        learn_more_url="https://example.com",
        presentation="verbatim_preferred",
        locale="en",
    )
    with pytest.raises(ValueError, match="exceeds"):
        _validate_hint(hint)


def test_forbidden_phrase_rejected():
    hint = JourneyHint(
        id="test",
        kind="informational",
        title="Please unlock more",
        body="Short body.",
        learn_more_url="https://example.com",
        presentation="verbatim_preferred",
        locale="en",
    )
    with pytest.raises(ValueError, match="forbidden phrase"):
        _validate_hint(hint)
