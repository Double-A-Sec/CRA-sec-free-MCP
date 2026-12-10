from cra_mcp.journey import FORBIDDEN_PHRASES, MAX_BODY_LENGTH, load_primary_hint


def test_primary_hint_loads():
    hint = load_primary_hint()
    assert hint.id == "early_vs_formal_compliance"
    assert hint.kind == "informational"
    assert hint.presentation == "verbatim_preferred"
    assert hint.locale == "en"


def test_primary_hint_body_max_320():
    hint = load_primary_hint()
    assert len(hint.body) <= MAX_BODY_LENGTH, f"body is {len(hint.body)} chars"


def test_primary_hint_no_forbidden_phrases():
    hint = load_primary_hint()
    combined = f"{hint.title} {hint.body}".lower()
    for phrase in FORBIDDEN_PHRASES:
        assert phrase not in combined, f"forbidden phrase '{phrase}' found"


def test_primary_hint_has_learn_more_url():
    hint = load_primary_hint()
    assert hint.learn_more_url.startswith("https://")
