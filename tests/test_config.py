import asyncio

import pytest

from safereg.cli import main
from safereg.config import Settings
from safereg.monitor import run_forever, run_once


@pytest.mark.parametrize("values", [
    {"monitor_concurrency": 0}, {"monitor_concurrency": -1},
    {"monitor_interval": -1}, {"probe_timeout": 0},
    {"probe_timeout": -1}, {"probe_timeout": float("nan")},
    {"probe_timeout": float("inf")},
])
def test_invalid_runtime_budgets_are_rejected(values):
    with pytest.raises(ValueError):
        Settings(**values)


@pytest.mark.parametrize("interval", ["0", "-1"])
def test_cli_rejects_nonpositive_monitor_interval(interval, monkeypatch, tmp_path):
    monkeypatch.setenv("SAFEREG_DB", str(tmp_path / "registry.db"))

    async def unexpected_monitor(*args):
        raise AssertionError("invalid interval reached the monitor")

    monkeypatch.setattr("safereg.cli._monitor", unexpected_monitor)
    with pytest.raises(SystemExit) as error:
        main(["monitor", "--interval", interval])
    assert error.value.code == 2


async def test_monitor_rejects_deadlocking_or_busy_loop_budgets():
    with pytest.raises(ValueError):
        await asyncio.wait_for(run_forever(None, 0, stop=asyncio.Event()), timeout=0.1)
    with pytest.raises(ValueError):
        await run_once(None, concurrency=0)
