# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-unsafe
"""Phase-1 TC-10 and Phase-2 TC-36/90/91 RBB monitoring playbooks."""

from __future__ import annotations

import os
import re
import typing as t

from taac.test_as_a_config.types import Playbook, Step

from taac.playbooks.routing.factories.qual_rbb.rbb_traffic_foundation_playbook import (
    create_rbb_traffic_foundation_playbook,
)
from taac.stages.stage_definitions import create_steps_stage
from taac.steps.step_definitions import create_longevity_step, create_run_task_step
from taac.testconfigs.routing.util import bgp_rbb_constants as C
from taac.testconfigs.routing.util.bgp_rbb_scenario_profiles import (
    SRV6_3_USIDS_PROFILE,
)
from taac.testconfigs.routing.util.bgp_rbb_state_profiles import (
    build_rbb_state_audit_profiles,
)
from taac.testconfigs.routing.util.bgp_rbb_topology import RbbTopology
from taac.testconfigs.routing.util.bgp_rbb_traffic_profiles import (
    FORWARD,
    REVERSE,
    RbbTrafficFoundationProfile,
    build_rbb_traffic_foundation_profiles,
)

RESOURCE_SETTLE_SECONDS = int(os.environ.get("TAAC_RBB_RESOURCE_SETTLE_SECONDS", "15"))
CPU_SAMPLE_SECONDS = int(os.environ.get("TAAC_RBB_CPU_SAMPLE_SECONDS", "20"))
SYSTEM_CPU_THRESHOLD = float(os.environ.get("TAAC_RBB_SYSTEM_CPU_THRESHOLD", "90"))
SERVICE_CPU_THRESHOLD = float(os.environ.get("TAAC_RBB_SERVICE_CPU_THRESHOLD", "800"))
MEMORY_THRESHOLD_BYTES = int(
    os.environ.get("TAAC_RBB_MEMORY_THRESHOLD_BYTES", str(16 * 1024**3))
)


def _task(hostname: str, action: str, description: str, **params: t.Any) -> Step:
    return create_run_task_step(
        task_name="rbb_resource_monitor",
        params_dict={"hostname": hostname, "action": action, **params},
        description=description,
        start_traffic=False,
    )


def _direct_route(hostname: str, action: str) -> Step:
    params: dict[str, t.Any] = {
        "hostname": hostname,
        "action": action,
        "prefix": SRV6_3_USIDS_PROFILE.tail_prefix,
        "client": C.ROUTE_OWNER_TE_AGENT,
    }
    if action == "install":
        params.update(
            srv6_segments=list(SRV6_3_USIDS_PROFILE.encap_usids),
            srv6_tunnel_id=C.SRV6_TUNNEL_ID,
        )
    return create_run_task_step(
        task_name="rbb_srv6_direct_route",
        params_dict=params,
        description=f"[{action}] test-owned SRv6 route on {hostname}",
        start_traffic=False,
    )


def create_tc36_mysid_resource_playbook(topology: RbbTopology) -> Playbook:
    hosts = (topology.r1.hostname, topology.r2.hostname)
    steps: list[Step] = []
    for host in hosts:
        steps.append(
            _task(
                host,
                "snapshot",
                f"[TC-36:{host}] baseline",
                label="tc36_base",
                required_groups=["encapsulation"],
            )
        )
    for scale in (4, 8):
        for host in hosts:
            steps.append(
                _task(
                    host,
                    "program_mysids",
                    f"[TC-36:{host}] program {scale} test MySIDs",
                    target_count=scale,
                )
            )
        steps.append(
            create_longevity_step(
                duration=RESOURCE_SETTLE_SECONDS,
                description=f"[TC-36] wait for resource counters at scale {scale}",
                start_traffic=False,
            )
        )
        for host in hosts:
            steps.append(
                _task(
                    host,
                    "assert_delta",
                    f"[TC-36:{host}] used/available resources at scale {scale}",
                    baseline_label="tc36_base",
                    label=f"tc36_scale_{scale}",
                    minimum_mysid_delta=scale,
                    required_groups=["encapsulation"],
                )
            )
    return Playbook(
        name="rbb_p2_tc36_mysid_resource_usage",
        description=(
            "phase2:TC-36 [FULL]: program MySIDs at two scales and correlate "
            "hardware entries used with remaining capacity"
        ),
        prechecks=[],
        postchecks=[],
        stages=[create_steps_stage(steps=steps, description="phase2:TC-36")],
        cleanup_steps=[
            _task(
                host,
                "cleanup_mysids",
                f"[TC-36:{host}] remove only test-owned MySIDs",
                best_effort=True,
            )
            for host in hosts
        ],
        device_regexes=[f"^{re.escape(topology.r1.hostname)}$"],
    )


def create_tc90_hardware_resource_playbook(topology: RbbTopology) -> Playbook:
    r1, r2 = topology.r1.hostname, topology.r2.hostname
    steps = [
        _task(
            host,
            "snapshot",
            f"[TC-90:{host}] baseline hardware tables",
            label="tc90_base",
        )
        for host in (r1, r2)
    ]
    steps.extend(
        [
            _direct_route(r1, "install"),
            create_longevity_step(
                duration=RESOURCE_SETTLE_SECONDS,
                description="[TC-90] settle route/NH/NHG/SRv6 programming",
                start_traffic=False,
            ),
            *[
                _task(
                    host,
                    "assert_delta",
                    f"[TC-90:{host}] TCAM/LPM/EM/resolution/encapsulation snapshot",
                    baseline_label="tc90_base",
                    label="tc90_programmed",
                )
                for host in (r1, r2)
            ],
            _direct_route(r1, "delete"),
        ]
    )
    return Playbook(
        name="rbb_p2_tc90_hardware_resource_monitoring",
        description=(
            "phase2:TC-90 [FULL]: capture TCAM, LPM, EM, resolution and "
            "encapsulation resources before and after SRv6 programming"
        ),
        prechecks=[], postchecks=[],
        stages=[create_steps_stage(steps=steps, description="phase2:TC-90")],
        cleanup_steps=[_direct_route(r1, "delete")],
        device_regexes=[f"^{re.escape(r1)}$"],
    )


def _traffic_profile(
    topology: RbbTopology, testplan_id: str, name: str
) -> RbbTrafficFoundationProfile:
    exact = next(
        profile
        for profile in build_rbb_traffic_foundation_profiles(topology)
        if profile.testplan_id == "phase1:TC-07"
    )
    return RbbTrafficFoundationProfile(
        testplan_id=testplan_id,
        playbook_name=name,
        title="bidirectional traffic, route and counter validation",
        routes=exact.routes,
        ixia_received_routes=exact.ixia_received_routes,
        directions=(FORWARD, REVERSE),
        correlate_counters=True,
    )


def create_tc91_cpu_monitoring_playbook(topology: RbbTopology) -> Playbook:
    profile = _traffic_profile(topology, "phase2:TC-91", "rbb_p2_tc91_cpu_monitoring")
    playbook = create_rbb_traffic_foundation_playbook(
        profile, topology=topology,
        r1_hostname=topology.r1.hostname, r2_hostname=topology.r2.hostname,
    )
    stages = list(playbook.stages)
    stages.insert(
        1,
        create_steps_stage(
            steps=[_direct_route(topology.r1.hostname, "install")],
            description="phase2:TC-91 route/NHG/SRv6 programming",
        ),
    )
    stages.append(
        create_steps_stage(
            steps=[
                create_longevity_step(
                    duration=CPU_SAMPLE_SECONDS,
                    description="[TC-91] complete at least two CPU polls",
                    start_traffic=False,
                ),
                *[
                    _task(
                        host,
                        "assert_cpu",
                        f"[TC-91:{host}] bounded system and service CPU",
                        window_seconds=CPU_SAMPLE_SECONDS + 120,
                        system_threshold=SYSTEM_CPU_THRESHOLD,
                        service_threshold=SERVICE_CPU_THRESHOLD,
                    )
                    for host in (topology.r1.hostname, topology.r2.hostname)
                ],
                _direct_route(topology.r1.hostname, "delete"),
            ],
            description="phase2:TC-91 CPU evidence",
        )
    )
    return playbook(
        description=(
            "phase2:TC-91 [FULL]: measure whole-system and per-service CPU "
            "during route convergence and bidirectional traffic"
        ),
        stages=stages,
        cleanup_steps=[
            *(playbook.cleanup_steps or []),
            _direct_route(topology.r1.hostname, "delete"),
        ],
    )


def create_tc10_system_health_playbook(topology: RbbTopology) -> Playbook:
    profile = _traffic_profile(
        topology, "phase1:TC-10", "rbb_p1_tc10_system_health_audit"
    )
    playbook = create_rbb_traffic_foundation_playbook(
        profile, topology=topology,
        r1_hostname=topology.r1.hostname, r2_hostname=topology.r2.hostname,
    )
    catalogs = {
        item.testplan_id: item
        for item in build_rbb_state_audit_profiles(topology, SRV6_3_USIDS_PROFILE)
    }
    audit_steps: list[Step] = []
    for role, host in (("r1", topology.r1.hostname), ("r2", topology.r2.hostname)):
        merged: dict[str, list[t.Any]] = {
            "routes": [], "ndp": [], "mysids": [],
            "active_services": [], "interfaces_up": [],
        }
        for testplan_id in (
            "phase2:TC-110",
            "phase2:TC-111",
            "phase2:TC-112",
            "phase1:TC-10",
        ):
            evidence = catalogs[testplan_id].to_task_params(role)
            for key in merged:
                merged[key].extend(evidence[key])
        edge = topology.node(role).primary_ixia_interface
        if edge:
            merged["interfaces_up"].append(edge)
        audit_steps.extend(
            [
                _task(
                    host,
                    "health_baseline",
                    f"[TC-10:{role}] health baseline",
                    label="tc10",
                ),
                create_run_task_step(
                    task_name="rbb_state_audit",
                    params_dict={
                        "hostname": host,
                        "gate": "phase1:TC-10",
                        **merged,
                        "bgp_all_established": True,
                    },
                    description=f"[TC-10:{role}] sessions and structured state",
                    start_traffic=False,
                ),
            ]
        )
    stages = list(playbook.stages)
    stages.insert(
        0, create_steps_stage(steps=audit_steps, description="phase1:TC-10 pre-audit")
    )
    stages.append(
        create_steps_stage(
            steps=[
                *[
                    _task(
                        host,
                        "assert_health",
                        f"[TC-10:{role}] crashes, restarts, CPU and memory",
                        label="tc10",
                        memory_threshold_bytes=MEMORY_THRESHOLD_BYTES,
                        system_cpu_threshold=SYSTEM_CPU_THRESHOLD,
                        service_cpu_threshold=SERVICE_CPU_THRESHOLD,
                    )
                    for role, host in (
                        ("r1", topology.r1.hostname),
                        ("r2", topology.r2.hostname),
                    )
                ]
            ],
            description="phase1:TC-10 final health evidence",
        )
    )
    return playbook(
        description=(
            "phase1:TC-10 [FULL]: final services, sessions, interfaces, "
            "RIB/FIB, counters, crash, CPU, memory and IXIA traffic audit"
        ),
        stages=stages,
    )


__all__ = [
    "create_tc10_system_health_playbook",
    "create_tc36_mysid_resource_playbook",
    "create_tc90_hardware_resource_playbook",
    "create_tc91_cpu_monitoring_playbook",
]
