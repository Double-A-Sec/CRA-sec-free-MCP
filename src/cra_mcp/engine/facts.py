"""Workspace facts collected by the bounded scanner."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass


@dataclass(frozen=True)
class WorkspaceFacts:
    workspace_root: str
    workspace_root_realpath: str
    existing_relative_paths: frozenset[str]
    path_pattern_hits: Mapping[str, frozenset[str]]
    # signal_id → relative paths where the marker was observed (ids only
    # in findings; path scoping keeps checks honest to relative_paths).
    text_signal_hits: Mapping[str, frozenset[str]]
    scannable_file_count: int

    def fingerprint_path_flags(self) -> tuple[str, ...]:
        return tuple(sorted(self.existing_relative_paths))

    def fingerprint_text_signals(self) -> tuple[str, ...]:
        pairs: list[str] = []
        for signal_id, paths in sorted(self.text_signal_hits.items()):
            for path in sorted(paths):
                pairs.append(f"{signal_id}:{path}")
        return tuple(pairs)

    def fingerprint_path_patterns(self) -> tuple[str, ...]:
        pairs: list[str] = []
        for pattern_id, paths in sorted(self.path_pattern_hits.items()):
            for path in sorted(paths):
                pairs.append(f"{pattern_id}:{path}")
        return tuple(pairs)
