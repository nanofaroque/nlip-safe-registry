"""Runtime settings (environment variables)."""

from __future__ import annotations

import os
import math
from dataclasses import dataclass, field


def _bool(v: str | None) -> bool:
    return (v or "").strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    db_path: str = field(default_factory=lambda: os.getenv("SAFEREG_DB", "safereg.db"))
    # Allow endpoints on private/loopback networks. Only for local dev & tests.
    allow_private_endpoints: bool = field(default_factory=lambda: _bool(os.getenv("SAFEREG_ALLOW_PRIVATE_ENDPOINTS")))
    # Seconds between in-process monitor sweeps; 0 disables (use the CLI/cron job instead).
    monitor_interval: int = field(default_factory=lambda: int(os.getenv("SAFEREG_MONITOR_INTERVAL", "0")))
    # Token for /api/admin/* (review queue). Admin API is disabled when unset.
    admin_token: str | None = field(default_factory=lambda: os.getenv("SAFEREG_ADMIN_TOKEN") or None)
    probe_timeout: float = field(default_factory=lambda: float(os.getenv("SAFEREG_PROBE_TIMEOUT", "10")))
    prompt_shields_endpoint: str | None = field(
        default_factory=lambda: os.getenv("SAFEREG_PROMPT_SHIELDS_ENDPOINT") or None)
    prompt_shields_key: str | None = field(default_factory=lambda: os.getenv("SAFEREG_PROMPT_SHIELDS_KEY") or None)
    monitor_concurrency: int = field(default_factory=lambda: int(os.getenv("SAFEREG_MONITOR_CONCURRENCY", "8")))

    def __post_init__(self) -> None:
        if self.monitor_interval < 0:
            raise ValueError("SAFEREG_MONITOR_INTERVAL must be nonnegative (0 disables monitoring)")
        if self.monitor_concurrency < 1:
            raise ValueError("SAFEREG_MONITOR_CONCURRENCY must be positive")
        if not math.isfinite(self.probe_timeout) or self.probe_timeout <= 0:
            raise ValueError("SAFEREG_PROBE_TIMEOUT must be finite and positive")


def configure_detectors(settings: Settings) -> tuple[list[str], list]:
    """Register optional ML detectors. Returns (enabled layer names, detectors added by this call)."""
    from . import xpia
    enabled, added = ["rules", "intent"], []
    if settings.prompt_shields_endpoint and settings.prompt_shields_key:
        from .prompt_shields import PromptShieldsDetector
        if not any(isinstance(d, PromptShieldsDetector) for d in xpia._extra_detectors):
            det = PromptShieldsDetector(settings.prompt_shields_endpoint, settings.prompt_shields_key)
            xpia.register_detector(det)
            added.append(det)
        enabled.append("azure-prompt-shields")
    return enabled, added
