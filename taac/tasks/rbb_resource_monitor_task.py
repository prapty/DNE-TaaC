# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-unsafe
"""RBB hardware-resource and CPU monitoring for TC-36/90/91.

The task fails closed when FBOSS does not publish required hardware evidence.
Object dumps prove what is programmed; ``HwResourceStats`` proves remaining
capacity where supported. Exact-match occupancy uses the SAI neighbor-entry
inventory on platforms which do not export an EM capacity counter.
"""

from __future__ import annotations

import ipaddress
import re
import time
import typing as t

from taac.constants import TestCaseFailure
from taac.libs.collectors.cpu_utilization_collector import (
    CpuUtilizationCollector,
    SYSTEM_CPU_KEY,
)
from taac.libs.collectors.memory_utilization_collector import (
    MemoryUtilizationCollector,
)
from taac.libs.collectors.registry import get_collector
from taac.libs.collectors.systemd_state_collector import (
    SystemdStateCollector,
    SystemdUnitState,
)
from taac.tasks.base_task import BaseTask
from taac.utils.driver_factory import async_get_device_driver

_COUNTERS = frozenset(
    {
        "hw_table_stats_stale",
        "l3_host_max",
        "l3_host_used",
        "l3_host_free",
        "l3_nexthops_max",
        "l3_nexthops_used",
        "l3_nexthops_free",
        "l3_ecmp_groups_max",
        "l3_ecmp_groups_used",
        "l3_ecmp_groups_free",
        "l3_ecmp_group_memers_free",
        "lpm_ipv4_max",
        "lpm_ipv4_used",
        "lpm_ipv4_free",
        "lpm_ipv6_mask_0_64_max",
        "lpm_ipv6_mask_0_64_used",
        "lpm_ipv6_mask_0_64_free",
        "lpm_ipv6_mask_65_127_max",
        "lpm_ipv6_mask_65_127_used",
        "lpm_ipv6_mask_65_127_free",
        "lpm_ipv6_free",
        "lpm_table_max",
        "lpm_table_used",
        "lpm_table_free",
        "acl_entries_max",
        "acl_entries_used",
        "acl_entries_free",
        "em_entries_max",
        "em_entries_used",
        "em_entries_free",
        "my_sid_entries_free",
    }
)

_RESOURCE_GROUPS: t.Mapping[str, tuple[str, ...]] = {
    "tcam": ("acl_entries_free", "acl_entries_used", "acl_entries_max"),
    "lpm": (
        "lpm_table_free",
        "lpm_table_used",
        "lpm_table_max",
        "lpm_ipv6_free",
        "lpm_ipv4_free",
    ),
    # Broadcom platforms report exact-match utilization through the L3 host
    # table counters.  Other platforms expose the generic em_entries_* names.
    # Either family is authoritative EM-capacity evidence.
    "em": (
        "em_entries_free",
        "em_entries_used",
        "em_entries_max",
        "l3_host_free",
        "l3_host_used",
        "l3_host_max",
    ),
    "resolution": (
        "l3_nexthops_free",
        "l3_nexthops_used",
        "l3_nexthops_max",
        "l3_ecmp_groups_free",
        "l3_ecmp_groups_used",
        "l3_ecmp_groups_max",
    ),
    "encapsulation": ("my_sid_entries_free",),
}

_OBJECT_COMMANDS: t.Mapping[str, tuple[str, str]] = {
    "routes": ("fboss2 show hw-object ROUTE_ENTRY", r"(?m)^RouteEntry\("),
    "next_hops": ("fboss2 show hw-object NEXT_HOP", r"(?m)^NextHopSaiId\("),
    "nhgs": (
        "fboss2 show hw-object NEXT_HOP_GROUP",
        r"(?m)^NextHopGroupSaiId\(",
    ),
    "srv6_tunnels": ("fboss2 show hw-object SRV6", r"(?m)^TunnelSaiId\("),
    "mysids": ("fboss2 show hw-object SRV6", r"(?m)^MySidEntry\("),
    "exact_match": (
        "fboss2 show hw-object NEIGHBOR_ENTRY",
        r"(?m)^NeighborEntry\(",
    ),
}

_TEST_MYSID_PREFIX_LENGTH = 48


def _parse_fb303_counters(output: str) -> dict[str, int]:
    result: dict[str, int] = {}
    for line in output.replace("\r", "").splitlines():
        fields = line.split()
        if len(fields) < 3:
            continue
        name, raw = fields[-2], fields[-1]
        if name not in _COUNTERS or not re.fullmatch(r"-?[0-9]+", raw):
            continue
        value = int(raw)
        if name in result and result[name] != value:
            raise TestCaseFailure(
                f"conflicting HwResourceStats values for {name}: "
                f"{result[name]} and {value}"
            )
        result[name] = value
    return result


def _count_objects(output: str, pattern: str) -> int:
    return len(re.findall(pattern, output))


class RbbResourceMonitorTask(BaseTask):
    """Capture/compare resource snapshots and validate collector CPU peaks."""

    NAME = "rbb_resource_monitor"

    def _data_get(self, key: str, default: t.Any = None) -> t.Any:
        """Read task data through the shared-data mapping abstraction.

        ``BaseTask._data`` can be a ``_SharedDataView``.  It deliberately
        overrides ``__contains__`` and ``__getitem__``, while ``dict.get``
        would inspect the empty wrapper dictionary itself and lose values
        written by an earlier registered-task instance.
        """
        return self._data[key] if key in self._data else default

    async def _snapshot(
        self, hostname: str, required_groups: t.Sequence[str]
    ) -> dict[str, t.Any]:
        driver = await async_get_device_driver(hostname)
        regex = "^(" + "|".join(sorted(_COUNTERS)) + ")$"
        output = await driver.async_run_cmd_on_shell(
            "fboss2 show fb303-counters --service agent --regex "
            + repr(regex)
        ) or ""
        counters = _parse_fb303_counters(output)
        if counters.get("hw_table_stats_stale", 1) != 0:
            raise TestCaseFailure(
                f"{hostname}: FBOSS hardware resource statistics are missing or stale"
            )
        unknown_groups = sorted(set(required_groups) - set(_RESOURCE_GROUPS))
        if unknown_groups:
            raise ValueError(f"unknown hardware resource groups: {unknown_groups}")
        objects: dict[str, int] = {}
        command_outputs: dict[str, str] = {}
        for name, (command, pattern) in _OBJECT_COMMANDS.items():
            if command not in command_outputs:
                command_outputs[command] = (
                    await driver.async_run_cmd_on_shell(command) or ""
                )
            objects[name] = _count_objects(command_outputs[command], pattern)
        em_object_evidence = "Object type: neighbor-entry" in command_outputs.get(
            _OBJECT_COMMANDS["exact_match"][0], ""
        )
        missing_groups = [
            group
            for group in required_groups
            for names in (_RESOURCE_GROUPS[group],)
            if not any(name in counters for name in names)
            and not (group == "em" and em_object_evidence)
        ]
        if missing_groups:
            raise TestCaseFailure(
                f"{hostname}: HwResourceStats/object inventory does not expose "
                f"required TC-90 groups: {missing_groups}"
            )
        mysid_free = counters.get("my_sid_entries_free")
        if mysid_free is None:
            raise TestCaseFailure(
                f"{hostname}: my_sid_entries_free is unavailable; TC-36 needs "
                "a used/available hardware-capacity signal"
            )
        return {
            "epoch": time.time(),
            "counters": counters,
            "objects": objects,
            "evidence": {
                group: (
                    "SAI NEIGHBOR_ENTRY inventory"
                    if group == "em"
                    and not any(
                        name in counters for name in _RESOURCE_GROUPS[group]
                    )
                    else "HwResourceStats"
                )
                for group in required_groups
            },
        }

    def _snapshot_key(self, hostname: str, label: str) -> str:
        return f"rbb_resource_monitor:{hostname}:{label}"

    async def _capture(
        self, hostname: str, label: str, required_groups: t.Sequence[str]
    ) -> None:
        snapshot = await self._snapshot(hostname, required_groups)
        self._data[self._snapshot_key(hostname, label)] = snapshot
        self.logger.info(
            f"{hostname} [{label}] hardware resources: "
            f"counters={snapshot['counters']}, objects={snapshot['objects']}"
        )

    async def _assert_delta(
        self,
        hostname: str,
        baseline_label: str,
        current_label: str,
        *,
        minimum_mysid_delta: int = 0,
        required_groups: t.Sequence[str],
    ) -> None:
        key = self._snapshot_key(hostname, baseline_label)
        baseline = self._data_get(key)
        if not isinstance(baseline, dict):
            raise TestCaseFailure(
                f"{hostname}: resource baseline {baseline_label!r} was not captured"
            )
        current = await self._snapshot(hostname, required_groups)
        self._data[self._snapshot_key(hostname, current_label)] = current
        deltas = {
            name: current["objects"][name] - baseline["objects"][name]
            for name in _OBJECT_COMMANDS
        }
        my_sid_consumed = (
            baseline["counters"]["my_sid_entries_free"]
            - current["counters"]["my_sid_entries_free"]
        )
        if deltas["mysids"] < minimum_mysid_delta:
            raise TestCaseFailure(
                f"{hostname}: expected at least {minimum_mysid_delta} additional "
                f"MySID objects, observed delta {deltas['mysids']}"
            )
        if minimum_mysid_delta and my_sid_consumed < minimum_mysid_delta:
            raise TestCaseFailure(
                f"{hostname}: {deltas['mysids']} MySIDs were programmed but only "
                f"{my_sid_consumed} hardware slots were consumed"
            )
        if any(value < 0 for value in current["counters"].values()):
            raise TestCaseFailure(f"{hostname}: negative hardware resource counter")
        self.logger.info(
            f"{hostname} [{baseline_label}->{current_label}] object deltas="
            f"{deltas}, MySID slots consumed={my_sid_consumed}, "
            f"MySID slots available={current['counters']['my_sid_entries_free']}"
        )

    async def _assert_cpu(
        self,
        hostname: str,
        *,
        window_seconds: float,
        system_threshold: float,
        service_threshold: float,
    ) -> None:
        collector = get_collector(f"cpu_utilization:{hostname}")
        if not isinstance(collector, CpuUtilizationCollector):
            raise TestCaseFailure(
                f"{hostname}: no host-qualified CPU collector is running"
            )
        end = time.time()
        start = end - window_seconds
        samples = collector.samples_per_service_in_window(start, end)
        systemd = get_collector(f"systemd_state:{hostname}")
        if not isinstance(systemd, SystemdStateCollector):
            raise TestCaseFailure(
                f"{hostname}: no host-qualified systemd collector is running"
            )
        active_services = self._active_services(systemd, start, end)
        if not active_services:
            raise TestCaseFailure(
                f"{hostname}: TC-91 has no loaded/active service-state evidence"
            )
        required = [SYSTEM_CPU_KEY, *active_services]
        missing = [name for name in required if not samples.get(name)]
        if missing:
            raise TestCaseFailure(
                f"{hostname}: TC-91 has no CPU samples for {missing}; "
                "the measurement window must include at least two polls"
            )
        peaks = {name: max(samples[name]) for name in required}
        violations = {
            name: peak
            for name, peak in peaks.items()
            if peak
            > (system_threshold if name == SYSTEM_CPU_KEY else service_threshold)
        }
        self.logger.info(f"{hostname}: TC-91 CPU peaks={peaks}")
        if violations:
            raise TestCaseFailure(
                f"{hostname}: CPU threshold violations: {violations}; "
                f"system limit={system_threshold:g}%, per-service limit="
                f"{service_threshold:g}% of one core"
            )

    @staticmethod
    def _active_services(
        collector: SystemdStateCollector, start: float, end: float
    ) -> list[str]:
        """Return monitored units which were loaded and active in-window."""
        active: set[str] = set()
        for row in collector.get_rows_in_window(start, end):
            for service, state in row.per_service.items():
                if (
                    isinstance(state, SystemdUnitState)
                    and state.load_state == "loaded"
                    and state.active_state == "active"
                ):
                    active.add(service)
        return [service for service in collector.services if service in active]

    async def _health_baseline(self, hostname: str, label: str) -> None:
        driver = await async_get_device_driver(hostname)
        cores = await driver.async_run_cmd_on_shell(
            "find /var/tmp/cores -maxdepth 1 -type f -printf '%f\\n' 2>/dev/null | sort"
        ) or ""
        self._data[f"rbb_health:{hostname}:{label}"] = {
            "epoch": time.time(),
            "cores": tuple(cores.splitlines()),
        }

    async def _assert_health(
        self,
        hostname: str,
        label: str,
        *,
        memory_threshold_bytes: int,
        system_cpu_threshold: float,
        service_cpu_threshold: float,
    ) -> None:
        baseline = self._data_get(f"rbb_health:{hostname}:{label}")
        if not isinstance(baseline, dict):
            raise TestCaseFailure(f"{hostname}: health baseline {label!r} is missing")
        start, end = float(baseline["epoch"]), time.time()
        systemd = get_collector(f"systemd_state:{hostname}")
        memory = get_collector(f"memory_utilization:{hostname}")
        if not isinstance(systemd, SystemdStateCollector) or not isinstance(
            memory, MemoryUtilizationCollector
        ):
            raise TestCaseFailure(
                f"{hostname}: host-qualified systemd/memory collectors are missing"
            )
        unclean = systemd.unclean_samples_in_window(start, end)
        inactive = systemd.services_ever_inactive_in_window(start, end)
        restarted = systemd.services_restarted_in_window(start, end)
        memory_peaks = memory.max_per_service_in_window(start, end)
        active_services = self._active_services(systemd, start, end)
        if not active_services:
            raise TestCaseFailure(
                f"{hostname}: final health audit has no loaded/active "
                "service-state evidence"
            )
        missing_memory = [
            service for service in active_services if service not in memory_peaks
        ]
        memory_violations = {
            service: value
            for service, value in memory_peaks.items()
            if value > memory_threshold_bytes
        }
        driver = await async_get_device_driver(hostname)
        cores = await driver.async_run_cmd_on_shell(
            "find /var/tmp/cores -maxdepth 1 -type f -printf '%f\\n' 2>/dev/null | sort"
        ) or ""
        journal = await driver.async_run_cmd_on_shell(
            f"journalctl --since '@{int(start)}' -p err..alert --no-pager "
            "--output=short-iso 2>/dev/null"
        ) or ""
        journal_errors = [
            line
            for line in journal.splitlines()
            if line.strip() and line.strip() != "-- No entries --"
        ]
        new_cores = sorted(set(cores.splitlines()) - set(baseline["cores"]))
        failures = []
        if unclean:
            failures.append(f"unclean exits={unclean}")
        if inactive:
            failures.append(f"inactive services={inactive}")
        if restarted:
            failures.append(f"unexpected restarts={restarted}")
        if missing_memory:
            failures.append(f"missing memory samples={missing_memory}")
        if memory_violations:
            failures.append(f"memory violations={memory_violations}")
        if new_cores:
            failures.append(f"new core dumps={new_cores}")
        if journal_errors:
            failures.append(f"new error-priority journal entries={journal_errors}")
        if failures:
            raise TestCaseFailure(
                f"{hostname}: final health audit failed: " + "; ".join(failures)
            )
        await self._assert_cpu(
            hostname,
            window_seconds=max(1.0, end - start),
            system_threshold=system_cpu_threshold,
            service_threshold=service_cpu_threshold,
        )

    async def _program_mysids(
        self,
        hostname: str,
        target_count: int,
        srv6_segments: t.Sequence[str],
        srv6_tunnel_id: str,
    ) -> None:
        if target_count < 1 or target_count > 64:
            raise ValueError("target_count must be in 1..64")
        driver = await async_get_device_driver(hostname)
        from facebook.network.Address.types import BinaryAddress, IPPrefix
        from neteng.fboss.common.types import MySidType, NextHopThrift, TunnelType
        from neteng.fboss.ctrl.types import MySidEntry

        from taac.tasks.rbb_srv6_direct_route_task import _build_srv6_next_hop

        if not srv6_segments:
            raise ValueError("program_mysids requires at least one SRv6 segment")
        segment_addrs = [
            BinaryAddress(addr=ipaddress.ip_address(segment).packed)
            for segment in srv6_segments
        ]

        prefixes = [
            ipaddress.ip_network(
                f"fdad:fffe:{index:x}::/{_TEST_MYSID_PREFIX_LENGTH}"
            )
            for index in range(1, target_count + 1)
        ]
        ownership_key = f"rbb_resource_monitor:{hostname}:mysids"
        owned: set[str] = set(self._data_get(ownership_key, ()))
        async with driver.async_agent_client as agent:
            existing = {
                ipaddress.ip_address(entry.mySid.prefixAddress.addr).compressed
                for entry in await agent.getMySidEntries()
            }
            source_next_hop = None
            for entry in await agent.getMySidEntries():
                candidates = getattr(entry, "nextHops", None) or ()
                if candidates:
                    source_next_hop = candidates[0]
                    break
            if source_next_hop is None:
                raise TestCaseFailure(
                    f"{hostname}: no configured MySID next hop is available "
                    "to resolve test-owned binding MySIDs"
                )
            binding_next_hop = _build_srv6_next_hop(
                NextHopThrift,
                TunnelType.SRV6_ENCAP,
                source_next_hop,
                segment_addrs,
                srv6_tunnel_id,
            )
            additions = []
            for prefix in prefixes:
                address = prefix.network_address.compressed
                if address in existing and address not in owned:
                    raise TestCaseFailure(
                        f"{hostname}: refusing to adopt existing MySID {prefix}"
                    )
                if address not in existing:
                    additions.append(
                        MySidEntry(
                            type=MySidType.BINDING_MICRO_SID,
                            mySid=IPPrefix(
                                prefixAddress=BinaryAddress(
                                    addr=prefix.network_address.packed
                                ),
                                prefixLength=prefix.prefixlen,
                            ),
                            nextHops=[binding_next_hop],
                        )
                    )
            if additions:
                await agent.addMySidEntries(additions)
                owned.update(
                    ipaddress.ip_address(entry.mySid.prefixAddress.addr).compressed
                    for entry in additions
                )
                self._data[ownership_key] = tuple(sorted(owned))

    async def _cleanup_mysids(self, hostname: str) -> None:
        driver = await async_get_device_driver(hostname)
        from facebook.network.Address.types import BinaryAddress, IPPrefix

        ownership_key = f"rbb_resource_monitor:{hostname}:mysids"
        owned = set(self._data_get(ownership_key, ()))
        if not owned:
            return
        prefixes = [
            IPPrefix(
                prefixAddress=BinaryAddress(
                    addr=ipaddress.ip_address(addr).packed
                ),
                prefixLength=_TEST_MYSID_PREFIX_LENGTH,
            )
            for addr in sorted(owned)
        ]
        async with driver.async_agent_client as agent:
            await agent.deleteMySidEntries(prefixes)
        self._data[ownership_key] = ()

    async def run(self, params: dict[str, t.Any]) -> None:
        hostname = params.get("hostname") or self.hostname
        if not isinstance(hostname, str) or not hostname:
            raise ValueError("rbb_resource_monitor requires hostname")
        action = params.get("action")
        required_groups = params.get("required_groups", list(_RESOURCE_GROUPS))
        if not isinstance(required_groups, list) or not all(
            isinstance(group, str) for group in required_groups
        ):
            raise ValueError("required_groups must be a JSON string list")
        if action == "snapshot":
            await self._capture(
                hostname,
                str(params.get("label", "snapshot")),
                required_groups,
            )
        elif action == "assert_delta":
            await self._assert_delta(
                hostname,
                str(params.get("baseline_label", "baseline")),
                str(params.get("label", "current")),
                minimum_mysid_delta=int(params.get("minimum_mysid_delta", 0)),
                required_groups=required_groups,
            )
        elif action == "program_mysids":
            segments = params.get("srv6_segments")
            tunnel_id = params.get("srv6_tunnel_id")
            if not isinstance(segments, list) or not all(
                isinstance(segment, str) for segment in segments
            ):
                raise ValueError("srv6_segments must be a JSON string list")
            if not isinstance(tunnel_id, str) or not tunnel_id:
                raise ValueError("srv6_tunnel_id must be a non-empty string")
            await self._program_mysids(
                hostname,
                int(params.get("target_count", 0)),
                segments,
                tunnel_id,
            )
        elif action == "cleanup_mysids":
            try:
                await self._cleanup_mysids(hostname)
            except Exception:
                if not params.get("best_effort", False):
                    raise
                self.logger.error(f"{hostname}: best-effort MySID cleanup failed")
        elif action == "assert_cpu":
            await self._assert_cpu(
                hostname,
                window_seconds=float(params.get("window_seconds", 300)),
                system_threshold=float(params.get("system_threshold", 90)),
                service_threshold=float(params.get("service_threshold", 800)),
            )
        elif action == "health_baseline":
            await self._health_baseline(
                hostname, str(params.get("label", "health"))
            )
        elif action == "assert_health":
            await self._assert_health(
                hostname,
                str(params.get("label", "health")),
                memory_threshold_bytes=int(
                    params.get("memory_threshold_bytes", 16 * 1024**3)
                ),
                system_cpu_threshold=float(params.get("system_cpu_threshold", 90)),
                service_cpu_threshold=float(
                    params.get("service_cpu_threshold", 800)
                ),
            )
        else:
            raise ValueError(f"unsupported rbb_resource_monitor action: {action!r}")


__all__ = ["RbbResourceMonitorTask", "_count_objects", "_parse_fb303_counters"]
