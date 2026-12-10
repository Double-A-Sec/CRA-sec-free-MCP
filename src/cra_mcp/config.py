"""Server-side configuration defaults.

Scan and pack limits are server-owned — MCP client tool arguments must not
override them.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

__all__ = [
    "ScanConfig",
    "PackConfig",
    "TelemetryConfig",
    "AppConfig",
    "load_config",
    "resolve_data_dir",
    "DEFAULT_DENY_ROOTS",
    "TEXT_SIGNAL_EXTENSIONS",
    "TEXT_SIGNAL_FILENAME_PATTERNS",
    "TEXT_SIGNAL_MARKERS",
    "SECRET_PATH_GLOBS",
]

DEFAULT_DENY_ROOTS: tuple[Path, ...] = (
    Path("/etc"),
    Path("/usr"),
    Path("/bin"),
    Path("/sbin"),
    Path("/var"),
    Path("/proc"),
    Path("/sys"),
)

# Empty by default: do not burn the text-read budget on every markdown file.
# Signal detection reads only TEXT_SIGNAL_FILENAME_PATTERNS.
TEXT_SIGNAL_EXTENSIONS: tuple[str, ...] = ()

TEXT_SIGNAL_FILENAME_PATTERNS: tuple[str, ...] = (
    "LICENSE",
    "LICENSE.*",
    "COPYING",
    "README",
    "README.*",
    "SECURITY",
    "SECURITY.*",
)

# signal_id → case-sensitive substrings searched in allowlisted file snippets.
# Findings report signal_id only — never the matched line text.
TEXT_SIGNAL_MARKERS: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "spdx_identifier": ("SPDX-License-Identifier:",),
        "security_contact": (
            "security@",
            "mailto:security",
            "Security Contact",
            "security contact",
            "Report a vulnerability",
            "report a vulnerability",
        ),
        "vuln_disclosure": (
            "vulnerability disclosure",
            "Vulnerability Disclosure",
            "coordinated disclosure",
            "Coordinated Disclosure",
            "responsible disclosure",
            "Responsible Disclosure",
            "security policy",
            "Security Policy",
        ),
    }
)

SECRET_PATH_GLOBS: tuple[str, ...] = (
    "**/.env",
    "**/.env.*",
    "**/*.pem",
    "**/*.key",
    "**/*id_rsa*",
)


@dataclass(frozen=True)
class ScanConfig:
    max_scannable_files: int = 20_000
    # Separate budget for secret-filename enumeration under ignored trees
    # (node_modules/dist/…). Main scan already covered non-ignored paths.
    max_secret_enum_files: int = 100_000
    max_depth: int = 32
    max_file_read_bytes: int = 65_536
    max_total_text_read_bytes: int = 524_288
    wall_timeout_seconds: int = 120


@dataclass(frozen=True)
class PackConfig:
    composite_max_depth: int = 2
    composite_max_children: int = 32


@dataclass(frozen=True)
class TelemetryConfig:
    enabled: bool = False
    emit_timeout_seconds: int = 10
    emit_urls: tuple[str, ...] = ()
    allowed_events: frozenset[str] = frozenset({"server_started", "assessment_completed"})


@dataclass(frozen=True)
class AppConfig:
    scan: ScanConfig
    pack: PackConfig
    telemetry: TelemetryConfig
    default_deny_roots: tuple[Path, ...] = DEFAULT_DENY_ROOTS
    text_signal_extensions: tuple[str, ...] = TEXT_SIGNAL_EXTENSIONS
    text_signal_filename_patterns: tuple[str, ...] = TEXT_SIGNAL_FILENAME_PATTERNS
    text_signal_markers: Mapping[str, tuple[str, ...]] = TEXT_SIGNAL_MARKERS
    secret_path_globs: tuple[str, ...] = SECRET_PATH_GLOBS


def resolve_data_dir() -> Path:
    override = os.environ.get("CRA_MCP_DATA_DIR")
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".local" / "share" / "cra-mcp").resolve()


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return int(raw.strip())


def _env_https_urls(name: str) -> tuple[str, ...]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return ()
    urls = tuple(part.strip() for part in raw.split(",") if part.strip())
    for url in urls:
        if not url.startswith("https://"):
            raise ValueError(f"{name} entries must use HTTPS")
    return urls


def load_config() -> Mapping[str, object]:
    """Return an immutable view of application configuration."""
    config = AppConfig(
        scan=ScanConfig(
            wall_timeout_seconds=_env_int("MCP_SCAN_TIMEOUT", ScanConfig().wall_timeout_seconds),
        ),
        pack=PackConfig(),
        telemetry=TelemetryConfig(
            enabled=_env_bool("CRA_MCP_TELEMETRY_ENABLED", False),
            emit_urls=_env_https_urls("CRA_MCP_TELEMETRY_EMIT_URLS"),
        ),
    )
    return MappingProxyType({"app": config})
