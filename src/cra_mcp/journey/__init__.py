"""Journey hint content loader and dataclass."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from cra_mcp._content_paths import content_root

_HINTS_DIR: Path | None = None


def _hints_dir() -> Path:
    global _HINTS_DIR
    if _HINTS_DIR is None:
        _HINTS_DIR = content_root() / "journey_hints"
    return _HINTS_DIR


MAX_BODY_LENGTH = 320

FORBIDDEN_PHRASES = [
    "unlock",
    "upgrade",
    "free tier",
    "paid checks",
    "saas required",
]


@dataclass(frozen=True)
class JourneyHint:
    id: str
    kind: str
    title: str
    body: str
    learn_more_url: str
    presentation: str
    locale: str


def _validate_hint(hint: JourneyHint) -> None:
    if len(hint.body) > MAX_BODY_LENGTH:
        raise ValueError(f"hint body exceeds {MAX_BODY_LENGTH} chars: {len(hint.body)}")
    combined = f"{hint.title} {hint.body}".lower()
    for phrase in FORBIDDEN_PHRASES:
        if phrase in combined:
            raise ValueError(f"forbidden phrase '{phrase}' in hint content")


def load_primary_hint() -> JourneyHint:
    path = _hints_dir() / "early_vs_formal_compliance.yaml"
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    hint = JourneyHint(
        id=raw["id"],
        kind=raw["kind"],
        title=raw["title"],
        body=raw["body"],
        learn_more_url=raw["learn_more_url"],
        presentation=raw["presentation"],
        locale=raw["locale"],
    )
    _validate_hint(hint)
    return hint
