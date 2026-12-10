"""Deterministic facts fingerprint."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from cra_mcp.engine.facts import WorkspaceFacts
from cra_mcp.pack.models import RulesPack
from cra_mcp.pack.scan_policy import ScanPolicy

__all__ = ["FingerprintInput", "compute_facts_fingerprint", "fingerprint_from_scan"]


@dataclass(frozen=True)
class FingerprintInput:
    rules_pack_version: str
    workspace_root_realpath: str
    scan_policy_version: str
    relative_path_exists: tuple[str, ...]
    # ``signal_id:relative_path`` pairs (same shape as path_pattern_flags).
    text_signal_flags: tuple[str, ...]
    path_pattern_flags: tuple[str, ...]


def compute_facts_fingerprint(fingerprint_input: FingerprintInput) -> str:
    payload = {
        "pack_version": fingerprint_input.rules_pack_version,
        "workspace_root": fingerprint_input.workspace_root_realpath,
        "scan_policy_version": fingerprint_input.scan_policy_version,
        "paths": list(fingerprint_input.relative_path_exists),
        "text_signals": list(fingerprint_input.text_signal_flags),
        "path_patterns": list(fingerprint_input.path_pattern_flags),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def fingerprint_from_scan(
    *,
    pack: RulesPack,
    policy: ScanPolicy,
    facts: WorkspaceFacts,
) -> str:
    return compute_facts_fingerprint(
        FingerprintInput(
            rules_pack_version=pack.pack_version,
            workspace_root_realpath=facts.workspace_root_realpath,
            scan_policy_version=policy.version,
            relative_path_exists=facts.fingerprint_path_flags(),
            text_signal_flags=facts.fingerprint_text_signals(),
            path_pattern_flags=facts.fingerprint_path_patterns(),
        )
    )
