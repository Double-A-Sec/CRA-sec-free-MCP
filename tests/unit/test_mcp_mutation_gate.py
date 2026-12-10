"""Unit tests for mcp mutation gate helpers."""

from __future__ import annotations

import importlib.util
from pathlib import Path

_GATE = Path(__file__).resolve().parents[2] / "scripts" / "mcp_mutation_gate.py"


def _load_gate():
    spec = importlib.util.spec_from_file_location("mcp_mutation_gate", _GATE)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_parse_survived_and_no_tests_status_lines() -> None:
    gate = _load_gate()
    sample = """
    cra_mcp.foo.x_a__mutmut_1: survived
    cra_mcp.foo.x_b__mutmut_2: no tests
    cra_mcp.foo.x_c__mutmut_3: killed
    not a status line
    """
    assert gate._parse_names(sample, "survived") == ["cra_mcp.foo.x_a__mutmut_1"]
    assert gate._parse_names(sample, "no tests") == ["cra_mcp.foo.x_b__mutmut_2"]
