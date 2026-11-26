# Copyright (c) Meta Platforms, Inc. and affiliates.

# pyre-unsafe
import typing as t
import unittest
from unittest.mock import AsyncMock, MagicMock

from taac.libs.collectors.cpu_utilization_collector import (
    CpuUtilizationCollector,
    SYSTEM_CPU_KEY,
)


def _make_driver(cpu_ns_by_service: t.Dict[str, t.Any]) -> MagicMock:
    driver = MagicMock()

    async def _run(cmd: str) -> str:
        units = cmd.split("systemctl show ", 1)[1].split(" -p ")[0].split()
        blocks = []
        for unit in units:
            if unit in cpu_ns_by_service:
                blocks.append(
                    f"Id={unit}.service\nLoadState=loaded\nActiveState=active\n"
                    f"CPUUsageNSec={cpu_ns_by_service[unit]}"
                )
            else:
                blocks.append(
                    f"Id={unit}.service\nLoadState=not-found\n"
                    f"ActiveState=inactive\nCPUUsageNSec="
                )
        return "\n\n".join(blocks)

    driver.async_run_cmd_on_shell = AsyncMock(side_effect=_run)
    driver.async_get_systemctl_service_name = AsyncMock(
        side_effect=lambda service: service
    )
    return driver


class TestCpuUtilizationCollector(unittest.IsolatedAsyncioTestCase):
    async def test_cgroup_fallback_when_systemd_accounting_is_disabled(self) -> None:
        driver = MagicMock()

        async def _run(cmd: str) -> str:
            if cmd.startswith("systemctl show "):
                return (
                    "Id=agent.service\nLoadState=loaded\nActiveState=active\n"
                    "CPUUsageNSec=[not set]\n"
                    "ControlGroup=/system.slice/agent.service"
                )
            if cmd.startswith("awk -v key="):
                return "agent=1234000\n"
            if cmd == "sed -n '1p' /proc/stat":
                return "cpu  10 0 10 80 0 0 0 0"
            raise AssertionError(cmd)

        driver.async_run_cmd_on_shell = AsyncMock(side_effect=_run)
        driver.async_get_systemctl_service_name = AsyncMock(
            side_effect=lambda service: service
        )
        collector = CpuUtilizationCollector(
            driver=driver, services=["agent"], host="dut1", tmp_path="/dev/null"
        )

        raw, notes = await collector._sample_all()

        self.assertEqual(raw["agent"], 1_234_000)
        self.assertEqual(notes, [])

    async def test_system_cpu_uses_proc_stat_busy_fraction(self) -> None:
        driver = _make_driver({"agent": 1_000_000_000})
        service_run = driver.async_run_cmd_on_shell.side_effect
        proc_rows = iter(("cpu  10 0 10 80 0 0 0 0", "cpu  30 0 20 150 0 0 0 0"))

        async def _run(cmd: str) -> str:
            if cmd == "sed -n '1p' /proc/stat":
                return next(proc_rows)
            return await service_run(cmd)

        driver.async_run_cmd_on_shell = AsyncMock(side_effect=_run)
        collector = CpuUtilizationCollector(
            driver=driver, services=["agent"], host="dut1", tmp_path="/dev/null"
        )
        await collector._poll_once()
        await collector._poll_once()
        self.assertAlmostEqual(collector.rows[-1].per_service[SYSTEM_CPU_KEY], 30.0)

    async def test_first_poll_produces_none_values(self) -> None:
        """First poll has no baseline -- per_service values should all be None."""
        driver = _make_driver({"agent": 1_000_000_000})
        collector = CpuUtilizationCollector(
            driver=driver, services=["agent"], host="dut1", tmp_path="/dev/null"
        )
        await collector._poll_once()
        self.assertEqual(len(collector.rows), 1)
        self.assertIsNone(collector.rows[0].per_service["agent"])

    async def test_second_poll_computes_delta_pct(self) -> None:
        """Second poll computes CPU% from the ns delta."""
        driver = _make_driver({"agent": 1_000_000_000})
        collector = CpuUtilizationCollector(
            driver=driver, services=["agent"], host="dut1", tmp_path="/dev/null"
        )
        await collector._poll_once()

        collector.driver = _make_driver({"agent": 6_000_000_000})
        await collector._poll_once()

        row = collector.rows[1]
        # 5e9 ns delta over the clamped 1.0s minimum wall_delta -> 500%.
        self.assertEqual(row.per_service["agent"], 500.0)

    async def test_ssh_error_resets_baseline(self) -> None:
        driver = _make_driver({"agent": 1_000_000_000})
        collector = CpuUtilizationCollector(
            driver=driver, services=["agent"], host="dut1", tmp_path="/dev/null"
        )
        await collector._poll_once()

        collector.driver.async_run_cmd_on_shell = AsyncMock(
            side_effect=RuntimeError("SSH down")
        )
        await collector._poll_once()

        collector.driver = _make_driver({"agent": 2_000_000_000})
        await collector._poll_once()
        self.assertIsNone(collector.rows[2].per_service["agent"])

    async def test_stale_baseline_after_long_gap_is_dropped(self) -> None:
        """A gap much larger than the poll interval (e.g. a poll timeout ate
        a cycle) must reset the baseline instead of diluting the delta over
        the whole gap."""
        driver = _make_driver({"agent": 1_000_000_000})
        collector = CpuUtilizationCollector(
            driver=driver,
            services=["agent"],
            host="dut1",
            tmp_path="/dev/null",
            interval_sec=5.0,
        )
        await collector._poll_once()
        self.assertIsNotNone(collector._last_wall)
        # simulate a large gap since the last poll
        collector._last_wall = t.cast(float, collector._last_wall) - 1000

        collector.driver = _make_driver({"agent": 6_000_000_000})
        await collector._poll_once()
        self.assertIsNone(collector.rows[1].per_service["agent"])


if __name__ == "__main__":
    unittest.main()
