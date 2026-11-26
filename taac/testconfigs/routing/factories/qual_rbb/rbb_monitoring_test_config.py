# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-unsafe
"""IXIA-backed RBB monitoring TestConfig for TC-10/36/90/91."""

from __future__ import annotations

import typing as t

from taac.test_as_a_config.types import TestConfig

from taac.playbooks.routing.factories.qual_rbb.rbb_monitoring_playbook import (
    create_tc10_system_health_playbook,
    create_tc36_mysid_resource_playbook,
    create_tc90_hardware_resource_playbook,
    create_tc91_cpu_monitoring_playbook,
)
from taac.testconfigs.routing.factories.qual_rbb.rbb_srv6_test_config import (
    _resolve_topology,
)
from taac.testconfigs.routing.factories.qual_rbb.rbb_traffic_foundation_test_config import (
    create_rbb_traffic_foundation_test_config,
)
from taac.testconfigs.routing.util.bgp_rbb_topology import RbbTopology

_BUILDERS = {
    "phase1:TC-10": create_tc10_system_health_playbook,
    "phase2:TC-36": create_tc36_mysid_resource_playbook,
    "phase2:TC-90": create_tc90_hardware_resource_playbook,
    "phase2:TC-91": create_tc91_cpu_monitoring_playbook,
}


def create_rbb_monitoring_test_config(
    topology: RbbTopology | None = None,
    *,
    name: str = "RBB_MONITORING_TEST",
    testplan_ids: t.Iterable[str] | None = None,
) -> TestConfig:
    topology = _resolve_topology(topology, include_traffic=True)
    requested = tuple(testplan_ids or _BUILDERS)
    if len(requested) != len(set(requested)):
        raise ValueError("duplicate RBB monitoring test-plan IDs")
    unknown = sorted(set(requested) - set(_BUILDERS))
    if unknown:
        raise ValueError(f"unknown RBB monitoring test-plan IDs: {unknown}")
    # Reuse the proven two-port IXIA/BGP rendering and transactional DUT-edge
    # setup.  TC-07 is selected only to construct that shared TestConfig; its
    # playbook is replaced below and is not executed by this suite.
    config = create_rbb_traffic_foundation_test_config(
        topology, name=name, testplan_ids=["phase1:TC-07"]
    )
    return config(
        playbooks=[_BUILDERS[testplan_id](topology) for testplan_id in requested]
    )


__all__ = ["create_rbb_monitoring_test_config"]
