#!/usr/bin/env python3
"""MCP mutation gate — fail on unledgered mutmut survivors.

Usage (from the repository root):
  uv run python scripts/mcp_mutation_gate.py              # evaluate existing mutmut results
  uv run python scripts/mcp_mutation_gate.py --run        # mutmut run then gate
  uv run python scripts/mcp_mutation_gate.py --run --max-children 4
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

_MCP_ROOT = Path(__file__).resolve().parents[1]
_LEDGER_PATH = _MCP_ROOT / "tests" / "mutation_ledger.toml"
_STATS_PATH = _MCP_ROOT / "mutants" / "mutmut-cicd-stats.json"
_STATUS_LINE = re.compile(r"^\s*(?P<name>\S+):\s*(?P<status>survived|no tests)\s*$")


def _mutmut_cmd(*args: str) -> list[str]:
    """Prefer ``uv run mutmut`` when uv is present (local); else PATH mutmut (CI)."""
    if shutil.which("uv"):
        return ["uv", "run", "mutmut", *args]
    return ["mutmut", *args]


def _warn(message: str) -> None:
    print(f"##vso[task.logissue type=warning]{message}")
    print(f"::warning::{message}")


def _load_ledger() -> dict[str, dict]:
    if not _LEDGER_PATH.is_file():
        return {}
    raw = tomllib.loads(_LEDGER_PATH.read_text(encoding="utf-8"))
    mutants = raw.get("mutants", {})
    if not isinstance(mutants, dict):
        return {}
    return {str(name): meta for name, meta in mutants.items() if isinstance(meta, dict)}


def _parse_names(results_text: str, status: str) -> list[str]:
    names: list[str] = []
    for line in results_text.splitlines():
        match = _STATUS_LINE.match(line)
        if match and match.group("status") == status:
            names.append(match.group("name"))
    return names


def _killed_count() -> int:
    """Prefer mutmut export-cicd-stats; fall back to results --all."""
    export = subprocess.run(
        _mutmut_cmd("export-cicd-stats"),
        cwd=_MCP_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if export.returncode == 0 and _STATS_PATH.is_file():
        try:
            return int(json.loads(_STATS_PATH.read_text(encoding="utf-8")).get("killed", 0))
        except (json.JSONDecodeError, TypeError, ValueError):
            pass

    results_all = subprocess.run(
        _mutmut_cmd("results", "--all", "true"),
        cwd=_MCP_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if results_all.returncode != 0:
        return 0
    return len(re.findall(r": killed\s*$", results_all.stdout, flags=re.M))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--run",
        action="store_true",
        help="Run mutmut before evaluating survivors",
    )
    parser.add_argument(
        "--max-children",
        type=int,
        default=int(os.environ.get("MUTATION_MAX_CHILDREN", "2")),
    )
    parser.add_argument(
        "--fail-on-no-tests",
        action="store_true",
        default=True,
        help="Fail when mutmut reports 'no tests' mutants (default: on)",
    )
    parser.add_argument(
        "--allow-no-tests",
        action="store_true",
        help="Do not fail on 'no tests' mutants (still warn)",
    )
    args = parser.parse_args()
    fail_on_no_tests = args.fail_on_no_tests and not args.allow_no_tests

    if args.run:
        run = subprocess.run(
            _mutmut_cmd("run", f"--max-children={args.max_children}"),
            cwd=_MCP_ROOT,
            check=False,
        )
        if run.returncode != 0:
            print("mutmut run failed", file=sys.stderr)
            return run.returncode or 1

    results = subprocess.run(
        _mutmut_cmd("results"),
        cwd=_MCP_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if results.returncode != 0:
        print(results.stderr or results.stdout, file=sys.stderr)
        return 1

    survivors = _parse_names(results.stdout, "survived")
    no_tests = _parse_names(results.stdout, "no tests")
    ledger = _load_ledger()
    unledgered = sorted(n for n in survivors if n not in ledger)
    ledgered = sorted(n for n in survivors if n in ledger)
    # Stale = ledgered but neither surviving nor 'no tests' (likely killed).
    still_present = set(survivors) | set(no_tests)
    stale = sorted(n for n in ledger if n not in still_present)
    no_tests_ledgered = sorted(n for n in no_tests if n in ledger)
    no_tests_unledgered = sorted(n for n in no_tests if n not in ledger)

    killed = _killed_count()
    print(f"mutmut survivors: {len(survivors)} (killed: {killed})")
    if no_tests:
        print(f"mutmut no-tests: {len(no_tests)}")
    if ledgered:
        print(f"Ledgered survivors ({len(ledgered)}): see tests/mutation_ledger.toml")
    if stale:
        _warn(
            "tests/mutation_ledger.toml has stale entries (mutant no longer survives "
            f"or has no tests — remove if killed): {', '.join(stale)}"
        )
    if no_tests_ledgered:
        _warn(
            "Ledger entries whose mutants now report 'no tests' (coverage regression, "
            f"not a kill): {', '.join(no_tests_ledgered)}"
        )

    exit_code = 0
    if unledgered:
        listing = "\n".join(f"    {n}: survived" for n in unledgered)
        print(
            f"{len(unledgered)} mutant(s) survived unaddressed:\n{listing}\n"
            "Strengthen tests (`mutmut show <name>`) or ledger as equivalent in "
            "tests/mutation_ledger.toml.",
            file=sys.stderr,
        )
        exit_code = 1

    if no_tests_unledgered:
        listing = "\n".join(f"    {n}: no tests" for n in no_tests_unledgered)
        msg = (
            f"{len(no_tests_unledgered)} mutant(s) had no tests under the mutmut "
            f"selection:\n{listing}\n"
            "Fix: broaden unit/integration coverage so mutmut can associate a test."
        )
        if fail_on_no_tests:
            print(msg, file=sys.stderr)
            exit_code = 1
        else:
            _warn(msg)

    if exit_code == 0:
        print("Mutation gate OK — no unledgered survivors.")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
