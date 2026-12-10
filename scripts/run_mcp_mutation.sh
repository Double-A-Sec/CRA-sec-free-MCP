#!/usr/bin/env bash
# Run mutmut for cra-mcp, then fail on unledgered survivors.
#
# Usage:
#   scripts/run_mcp_mutation.sh              # mutmut run + gate
#   scripts/run_mcp_mutation.sh --no-run     # gate only (reuse existing results)
#   MUTATION_MAX_CHILDREN=4 scripts/run_mcp_mutation.sh
#
# Prefers `uv run` when uv is available; otherwise uses PATH python/mutmut
# (CI docker images install via pip and do not ship uv).
set -euo pipefail
cd "$(dirname "$0")/.."

MAX_CHILDREN="${MUTATION_MAX_CHILDREN:-2}"
RUN_FLAG=(--run)

if [[ "${1:-}" == "--no-run" ]]; then
  RUN_FLAG=()
  shift
fi

if [[ "$#" -gt 0 ]]; then
  echo "unrecognized arguments: $*" >&2
  echo "usage: $0 [--no-run]" >&2
  exit 2
fi

if command -v uv >/dev/null 2>&1; then
  exec uv run python scripts/mcp_mutation_gate.py "${RUN_FLAG[@]}" --max-children "${MAX_CHILDREN}"
fi

exec python scripts/mcp_mutation_gate.py "${RUN_FLAG[@]}" --max-children "${MAX_CHILDREN}"
