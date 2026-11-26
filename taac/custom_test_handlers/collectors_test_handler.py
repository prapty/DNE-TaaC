#!/usr/bin/env python3
# Copyright (c) Meta Platforms, Inc. and affiliates.

# pyre-unsafe

"""Custom test handler that starts + stops OSS collectors around a test config.

Runs for EVERY test config under ``TAAC_OSS`` (see ``should_run``): continuous
CPU + memory + systemd-state sampling is part of the baseline OSS environment,
not a per-test opt-in, since the OSS path has no ODS to fall back on. Internal
mode keeps the tag-based opt-in, so the ``oss_collectors`` tag also selects
this handler there. A test config that needs collectors off — e.g. one where
the extra SSH polling would perturb what it measures — can tag itself
``no_oss_collectors``.

Runs as a sibling to the test config's own ``setup_tasks`` /
``teardown_tasks``, so it survives ``--skip-setup-tasks`` /
``--skip-teardown-tasks``.

Starts a ``CpuUtilizationCollector`` + ``MemoryUtilizationCollector`` +
``SystemdStateCollector`` per DUT in ``async_test_setUp`` and registers each
under a well-known name so the existing OSS-path health checks pick them up
and use window-based semantics instead of a single point-in-time SSH read.

Stops all in ``async_test_tearDown`` and clears the registry — critical
for tests that run back-to-back in the same runner process.

Registry key convention (matches what the health checks look for):

* ``"cpu_utilization"``  → the CPU collector
* ``"memory_utilization"`` → the memory collector
* ``"systemd_state"`` → the systemd unit-state collector
  (``UncleanExitHealthCheck`` today; future: ``SystemctlActiveState`` /
  ``ServiceRestart``)

Every FBOSS DUT gets collectors.  Host-qualified registry keys prevent a
multi-DUT test from accidentally evaluating R1 samples for R2.  The legacy
unqualified keys remain aliases for the first DUT for existing single-DUT
callers.
"""

import typing as t

from taac.custom_test_handlers.base_custom_test_handler import (
    BaseCustomTestHandler,
)
from taac.health_checks.constants import DEFAULT_SERVICE_NAMES
from taac.libs.collectors.cpu_utilization_collector import (
    CpuUtilizationCollector,
)
from taac.libs.collectors.memory_utilization_collector import (
    MemoryUtilizationCollector,
)
from taac.libs.collectors.registry import (
    register_collector,
    unregister_collector,
)
from taac.libs.collectors.systemd_state_collector import (
    SystemdStateCollector,
)
from taac.utils.driver_factory import async_get_device_driver
from taac.utils.oss_taac_constants import TAAC_OSS


# Default poll interval — 5s keeps SSH load reasonable while still catching
# short spikes. CPU / memory don't need sub-second resolution.
DEFAULT_POLL_INTERVAL_SEC: float = 5.0

# Opt-out tag for the OSS default-on behavior, for test configs where the
# collectors' periodic SSH polling would perturb what they measure.
OPT_OUT_TAG: str = "no_oss_collectors"


class CollectorsTestHandler(BaseCustomTestHandler):
    """Start / stop the OSS CPU + memory continuous-polling collectors."""

    SUPPORTED_TAGS = ["oss_collectors"]

    @classmethod
    def should_run(cls, tags: t.List[str]) -> bool:
        """On for every OSS test config unless opted out: the OSS health checks
        have no ODS to fall back on, so without a collector they silently SKIP.
        Internal mode keeps the plain tag-based opt-in.
        """
        if OPT_OUT_TAG in tags:
            return False
        if TAAC_OSS:
            return True
        return super().should_run(tags)

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._fboss_devices: t.List[str] = [
            device.name
            for device in self.test_topology.devices
            if device.attributes.operating_system == "FBOSS"
        ]
        self._cpu_collectors: t.Dict[str, CpuUtilizationCollector] = {}
        self._memory_collectors: t.Dict[str, MemoryUtilizationCollector] = {}
        self._systemd_state_collectors: t.Dict[str, SystemdStateCollector] = {}

    async def async_test_setUp(self) -> None:
        if not self._fboss_devices:
            self.logger.warning(
                "CollectorsTestHandler: no FBOSS devices in test topology; "
                "skipping CPU + memory collector setup."
            )
            return

        services = list(DEFAULT_SERVICE_NAMES)
        for index, dut in enumerate(self._fboss_devices):
            driver = await async_get_device_driver(dut)
            self.logger.info(
                f"CollectorsTestHandler: starting CPU + memory + systemd-state "
                f"collectors on {dut} "
                f"(services={services}, interval={DEFAULT_POLL_INTERVAL_SEC}s)"
            )
            cpu = CpuUtilizationCollector(
                driver=driver, services=services, host=dut,
                interval_sec=DEFAULT_POLL_INTERVAL_SEC,
            )
            mem = MemoryUtilizationCollector(
                driver=driver, services=services, host=dut,
                interval_sec=DEFAULT_POLL_INTERVAL_SEC,
            )
            systemd_state = SystemdStateCollector(
                driver=driver, services=services, host=dut,
                interval_sec=DEFAULT_POLL_INTERVAL_SEC,
            )
            for name, collector in (
                ("cpu_utilization", cpu),
                ("memory_utilization", mem),
                ("systemd_state", systemd_state),
            ):
                collector.start()
                register_collector(f"{name}:{dut}", collector)
                if index == 0:
                    register_collector(name, collector)
            self._cpu_collectors[dut] = cpu
            self._memory_collectors[dut] = mem
            self._systemd_state_collectors[dut] = systemd_state

    async def async_test_tearDown(self) -> None:
        # Stop the collectors first, THEN unregister — stopping while they're
        # still registered ensures late queries (from a straggler postcheck)
        # at least see the final rows before the slots empty. Only this
        # handler's own keys are dropped: the registry is shared, so
        # clear_collectors() here would discard other handlers' collectors
        # and reset the runner's test-case start timestamp.
        for collector in self._cpu_collectors.values():
            try:
                await collector.stop()
            except Exception as e:
                self.logger.warning(
                    f"CollectorsTestHandler: CPU collector stop() failed: {e}"
                )
        self._cpu_collectors.clear()

        for collector in self._memory_collectors.values():
            try:
                await collector.stop()
            except Exception as e:
                self.logger.warning(
                    f"CollectorsTestHandler: memory collector stop() failed: {e}"
                )
        self._memory_collectors.clear()

        for collector in self._systemd_state_collectors.values():
            try:
                await collector.stop()
            except Exception as e:
                self.logger.warning(
                    f"CollectorsTestHandler: systemd_state collector stop() failed: {e}"
                )
        self._systemd_state_collectors.clear()

        unregister_collector("cpu_utilization")
        unregister_collector("memory_utilization")
        unregister_collector("systemd_state")
        for dut in self._fboss_devices:
            unregister_collector(f"cpu_utilization:{dut}")
            unregister_collector(f"memory_utilization:{dut}")
            unregister_collector(f"systemd_state:{dut}")
