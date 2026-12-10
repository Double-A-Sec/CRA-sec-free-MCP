from cra_mcp.engine.fingerprint import FingerprintInput, compute_facts_fingerprint


def _input(**overrides) -> FingerprintInput:
    base = {
        "rules_pack_version": "2026.08.0",
        "workspace_root_realpath": "/tmp/ws",
        "scan_policy_version": "2026.08.0",
        "relative_path_exists": ("README.md",),
        "text_signal_flags": (),
        "path_pattern_flags": (),
    }
    base.update(overrides)
    return FingerprintInput(**base)


def test_stable_repeated_hash() -> None:
    first = compute_facts_fingerprint(_input())
    second = compute_facts_fingerprint(_input())
    assert first == second


def test_path_change_changes_hash() -> None:
    baseline = compute_facts_fingerprint(_input())
    changed = compute_facts_fingerprint(_input(relative_path_exists=("README.md", "NEW.md")))
    assert baseline != changed


def test_text_signal_flag_change_changes_hash() -> None:
    baseline = compute_facts_fingerprint(_input())
    changed = compute_facts_fingerprint(_input(text_signal_flags=("security_contact:SECURITY.md",)))
    assert baseline != changed


def test_body_change_ignored() -> None:
    """Fingerprint inputs never include file bodies."""
    payload = _input()
    serialized = str(payload)
    assert "secret" not in serialized
    assert "body" not in serialized.lower()
