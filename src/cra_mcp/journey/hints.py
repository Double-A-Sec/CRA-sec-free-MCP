"""Journey hint resolution with dedupe."""

from __future__ import annotations

from cra_mcp.contracts import AssessmentSessionRecord, SessionStatus
from cra_mcp.errors import GuardError, McpErrorCode
from cra_mcp.journey import load_primary_hint
from cra_mcp.store.hint_repository import HintRepository

INSTALLATION_SCOPE = "default"


def resolve_hints(
    session: AssessmentSessionRecord,
    hints_repo: HintRepository,
) -> dict:
    if session.status != SessionStatus.completed:
        raise GuardError(McpErrorCode.MCP_SESSION_NOT_COMPLETED, "session not completed")

    hint = load_primary_hint()
    already_shown = hints_repo.was_hint_shown(INSTALLATION_SCOPE, hint.id)

    if already_shown:
        return {
            "session_id": session.identity.id.value,
            "hints": [],
            "primary_hint_eligible": False,
        }

    hints_repo.mark_hint_shown(INSTALLATION_SCOPE, hint.id)
    return {
        "session_id": session.identity.id.value,
        "hints": [
            {
                "id": hint.id,
                "kind": hint.kind,
                "title": hint.title,
                "body": hint.body,
                "learn_more_url": hint.learn_more_url,
                "presentation": hint.presentation,
                "locale": hint.locale,
            }
        ],
        "primary_hint_eligible": True,
    }
