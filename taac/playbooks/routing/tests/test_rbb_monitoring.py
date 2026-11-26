# Copyright (c) Meta Platforms, Inc. and affiliates.

import unittest
import time
from unittest.mock import MagicMock, patch

from taac.libs.collectors.cpu_utilization_collector import (
    CpuUtilizationCollector,
    CpuUtilizationSample,
    SYSTEM_CPU_KEY,
)
from taac.libs.collectors.systemd_state_collector import (
    SystemdStateCollector,
    SystemdStateSample,
    SystemdUnitState,
)
from taac.tasks.rbb_resource_monitor_task import (
    RbbResourceMonitorTask,
    _count_objects,
    _parse_fb303_counters,
)
from taac.tasks.registry import TASK_NAME_TO_CLASS
from taac.testconfigs.routing.factories.qual_rbb.rbb_monitoring_test_config import (
    create_rbb_monitoring_test_config,
)
from taac.testconfigs.routing.util.bgp_rbb_topology import (
    CorePortChannel,
    IxiaEdge,
    NodeTopology,
    RbbTopology,
)


def _topology() -> RbbTopology:
    return RbbTopology(
        r1=NodeTopology(
            role="r1", hostname="monitor-r1",
            core_pcs=(
                CorePortChannel("port-channel1", ("eth1/1",)),
                CorePortChannel("port-channel2", ("eth1/2",)),
            ),
            ixia_edges=(IxiaEdge("eth1/5", "1/1"),),
        ),
        r2=NodeTopology(
            role="r2", hostname="monitor-r2",
            core_pcs=(
                CorePortChannel("port-channel1", ("eth1/1",)),
                CorePortChannel("port-channel2", ("eth1/2",)),
            ),
            ixia_edges=(IxiaEdge("eth1/6", "1/2"),),
        ),
        ixia_chassis="ixia.example",
    )


class RbbResourceParserTest(unittest.TestCase):
    def test_task_is_registered(self) -> None:
        self.assertIs(
            TASK_NAME_TO_CLASS["rbb_resource_monitor"], RbbResourceMonitorTask
        )

    def test_parses_only_exact_resource_counter_rows(self) -> None:
        output = """
 Source    Counter                    Value
 hwagent0 hw_table_stats_stale       0
 hwagent0 lpm_table_free             1234
 hwagent0 my_sid_entries_free        511
 swagent  unrelated.rate             99
"""
        self.assertEqual(
            _parse_fb303_counters(output),
            {
                "hw_table_stats_stale": 0,
                "lpm_table_free": 1234,
                "my_sid_entries_free": 511,
            },
        )

    def test_counts_actual_object_rows_not_headers(self) -> None:
        output = "Object type: my-sid-entry\nMySidEntry(one)\nMySidEntry(two)\n"
        self.assertEqual(_count_objects(output, r"(?m)^MySidEntry\("), 2)


class RbbResourceMonitorTaskTest(unittest.IsolatedAsyncioTestCase):
    async def test_shared_data_is_read_without_dict_get(self) -> None:
        shared = {}
        writer = RbbResourceMonitorTask(
            hostname="r1", logger=MagicMock(), shared_data=shared
        )
        reader = RbbResourceMonitorTask(
            hostname="r1", logger=MagicMock(), shared_data=shared
        )
        writer._data["baseline"] = {"epoch": 1}

        self.assertEqual(reader._data_get("baseline"), {"epoch": 1})
        self.assertIsNone(reader._data_get("absent"))

    async def test_cpu_assert_checks_system_and_every_service(self) -> None:
        now = time.time()
        collector = CpuUtilizationCollector(
            driver=MagicMock(), services=["bgpd", "openr"], host="r1",
            tmp_path="/dev/null",
        )
        collector.rows.append(
            CpuUtilizationSample(
                timestamp="now", epoch=now,
                per_service={SYSTEM_CPU_KEY: 45.0, "bgpd": 120.0, "openr": 80.0},
            )
        )
        systemd = SystemdStateCollector(
            driver=MagicMock(), services=["bgpd", "openr", "wedge_agent"],
            host="r1", tmp_path="/dev/null",
        )
        systemd.rows.append(
            SystemdStateSample(
                timestamp="now", epoch=now,
                per_service={
                    "bgpd": SystemdUnitState("loaded", "active"),
                    "openr": SystemdUnitState("loaded", "active"),
                    "wedge_agent": SystemdUnitState("not-found", "inactive"),
                },
            )
        )
        task = RbbResourceMonitorTask(hostname="r1", logger=MagicMock())
        with patch(
            "taac.tasks.rbb_resource_monitor_task.get_collector",
            side_effect=lambda key: (
                collector if key == "cpu_utilization:r1" else systemd
            ),
        ):
            await task._assert_cpu(
                "r1", window_seconds=30, system_threshold=90,
                service_threshold=800,
            )


class RbbMonitoringConfigTest(unittest.TestCase):
    def test_builds_four_independent_full_playbooks(self) -> None:
        config = create_rbb_monitoring_test_config(_topology())
        self.assertEqual(
            [playbook.name for playbook in config.playbooks],
            [
                "rbb_p1_tc10_system_health_audit",
                "rbb_p2_tc36_mysid_resource_usage",
                "rbb_p2_tc90_hardware_resource_monitoring",
                "rbb_p2_tc91_cpu_monitoring",
            ],
        )
        self.assertTrue(
            all("[FULL]" in playbook.description for playbook in config.playbooks)
        )
        self.assertTrue(all(endpoint.ixia_needed for endpoint in config.endpoints))

    def test_subset_selection_keeps_requested_order(self) -> None:
        config = create_rbb_monitoring_test_config(
            _topology(), testplan_ids=["phase2:TC-91", "phase2:TC-36"]
        )
        self.assertEqual(
            [playbook.name for playbook in config.playbooks],
            ["rbb_p2_tc91_cpu_monitoring", "rbb_p2_tc36_mysid_resource_usage"],
        )

    def test_unknown_selection_fails_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "unknown RBB monitoring"):
            create_rbb_monitoring_test_config(
                _topology(), testplan_ids=["phase2:TC-999"]
            )


if __name__ == "__main__":
    unittest.main()
