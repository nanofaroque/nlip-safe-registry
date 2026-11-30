"""Scheduled XPIA monitor: periodically re-verifies every published tool.

Each sweep, for every tool:
  1. re-scans the stored manifest with the current rule set,
  2. fetches the *live* definition from the endpoint and checks for drift (rug-pulls),
  3. replays publisher-declared examples and scans the real outputs,
and moves the tool between verified / under_review / quarantined / unreachable.
"""

from __future__ import annotations

import asyncio
import logging
from collections import Counter

from .service import CheckResult, Registry

log = logging.getLogger("safereg.monitor")


def summarize(results: list[CheckResult]) -> dict[str, int]:
    return dict(Counter(r.status.value for r in results))


async def run_once(registry: Registry, concurrency: int = 8) -> list[CheckResult]:
    if concurrency < 1:
        raise ValueError("monitor concurrency must be positive")
    results = await registry.check_all(concurrency)
    log.info("monitor sweep: %d tools checked %s", len(results), summarize(results))
    return results


async def run_forever(registry: Registry, interval: int, concurrency: int = 8,
                      stop: asyncio.Event | None = None) -> None:
    if interval <= 0 or concurrency < 1:
        raise ValueError("monitor interval and concurrency must be positive")
    stop = stop or asyncio.Event()
    while not stop.is_set():
        try:
            await run_once(registry, concurrency)
        except Exception:
            log.exception("monitor sweep failed")
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass
