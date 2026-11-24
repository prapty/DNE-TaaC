# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-unsafe
"""RBB SRv6-path counter-delta task (gate S25).

Asserts a real counter INCREASE across the traffic window, rather than merely
checking that a counter exists. The portable defaults measure the selected
core-egress and tail-edge path. Platforms with per-SRv6-object counters should
provide those through the documented command/regex overrides for strict
encapsulation/decapsulation evidence.

Two-phase, keyed by ``hostname:direction`` in the task's shared-data namespace
so a snapshot taken before traffic and an assert taken after traffic compare the
same counter on the same box:

* ``action="snapshot"`` — read the counter, store the baseline value.
* ``action="assert"``   — read the counter again, compute ``now - baseline`` and
  raise ``TestCaseFailure`` (a FAIL verdict) when the delta is below
  ``min_delta`` (default 1), i.e. no traffic crossed the selected measured
  path. With platform-specific SRv6-object overrides, the same result is strict
  encap/decap evidence.

The exact counter CLI + the integer-extraction regex are scenario-supplied
(``counter_cmd`` / ``counter_regex``; see ``bgp_rbb_scenario_profiles``) so the
device syntax lives with the scenario (§5.4) and the task stays generic. This is
a registered Task (not a new ``CheckName``) for the same schema-stability reason
as ``rbb_srv6_verify`` — no Thrift edit, no ``all_health_checks`` change.
"""

import math
import re
import time
import typing as t

from taac.constants import TestCaseFailure
from taac.tasks.base_task import BaseTask
from taac.utils.driver_factory import async_get_device_driver
from taac.utils.oss_taac_lib_utils import ConsoleFileLogger

_SNAPSHOT = "snapshot"
_ASSERT = "assert"


class RbbSrv6CounterDeltaTask(BaseTask):
    """Snapshot/assert a selected path or SRv6-object counter on one DUT."""

    # pyre-ignore[15]
    NAME: str = "rbb_srv6_counter_delta"

    def __init__(
        self,
        hostname: str | None = None,
        description: str | None = None,
        ixia: t.Any | None = None,
        logger: ConsoleFileLogger | None = None,
        shared_data: dict[t.Any, t.Any] | None = None,
    ) -> None:
        super().__init__(hostname, description, ixia, logger, shared_data)

    def _extract(self, output: str, regex: str) -> int | None:
        """Sum every captured integer, or return ``None`` when none matched."""
        total = 0
        found = False
        for m in re.finditer(regex, output):
            try:
                total += int(m.group(1).replace(",", ""))
                found = True
            except (IndexError, ValueError):
                continue
        return total if found else None

    @staticmethod
    def _ixia_counter(
        stats: t.Iterable[t.Mapping[str, t.Any]],
        traffic_item: str,
        field: str,
    ) -> int:
        """Return one traffic item's integer IXIA counter across all rows."""
        rows = [row for row in stats if row.get("identifier") == traffic_item]
        if not rows:
            raise TestCaseFailure(
                f"IXIA statistics have no row for traffic item {traffic_item!r}"
            )
        total = 0.0
        for index, row in enumerate(rows):
            if field not in row:
                raise TestCaseFailure(
                    f"IXIA statistics for {traffic_item!r} do not expose "
                    f"{field}; missing row {index}"
                )
            try:
                value = float(str(row[field]).replace(",", ""))
            except (TypeError, ValueError) as error:
                raise TestCaseFailure(
                    f"IXIA {field} for {traffic_item!r} is not numeric: "
                    f"{row[field]!r}"
                ) from error
            if not math.isfinite(value) or value < 0:
                raise TestCaseFailure(
                    f"IXIA {field} for {traffic_item!r} must be finite and "
                    f"non-negative, got {value}"
                )
            total += value
        rounded = round(total)
        if not math.isclose(total, rounded, abs_tol=1e-6):
            raise TestCaseFailure(
                f"IXIA {field} for {traffic_item!r} is not an integer "
                f"counter: {total}"
            )
        return int(rounded)

    async def run(self, params: dict[str, t.Any]) -> None:
        """Snapshot or assert an SRv6 counter delta.

        params:
            hostname: DUT to query (required).
            action: "snapshot" or "assert" (required).
            counter_cmd: shell command whose stdout carries the counter (required).
            counter_regex: regex with one integer capture group (required).
            direction: "encap" / "decap" label for the shared-data key + logs.
            min_delta: minimum required increase for "assert" (default 1).
            max_delta: optional maximum allowed increase. Setting min_delta=0
                with max_delta=0 proves a selected egress stayed idle.
            reference_hostname/reference_direction: optional previously asserted
                counter delta to compare against.
            min_reference_ratio: require this counter delta to be at least this
                fraction of the referenced delta.
            traffic_item/ixia_counter_field: optionally correlate the DUT delta
                with the named traffic item's IXIA counter (for example,
                ``tx_frames``). Both fields are required together.
            ixia_stats_cleared: declare that IXIA statistics were cleared before
                the snapshot, so the IXIA baseline is exactly zero.
            tolerance_percent/absolute_tolerance: allowed DUT/IXIA difference.
            allow_additional_dut_counts: when true, treat the selected DUT
                counter as aggregate telemetry: it must account for at least
                the IXIA delta, but unrelated additional increments are valid.
            min_ixia_value: minimum IXIA delta required for correlation.
            gate: human-readable gate label (optional).
        """
        hostname = params.get("hostname") or self.hostname
        if not hostname:
            raise ValueError("rbb_srv6_counter_delta requires 'hostname'")
        action = params.get("action")
        if action not in (_SNAPSHOT, _ASSERT):
            raise ValueError(
                f"rbb_srv6_counter_delta 'action' must be {_SNAPSHOT!r} or "
                f"{_ASSERT!r}, got {action!r}"
            )
        counter_cmd = params.get("counter_cmd")
        if not counter_cmd:
            raise ValueError("rbb_srv6_counter_delta requires 'counter_cmd'")
        counter_regex = params.get("counter_regex")
        if not counter_regex:
            raise ValueError("rbb_srv6_counter_delta requires 'counter_regex'")
        direction = params.get("direction", "srv6")
        gate = params.get("gate", "rbb_srv6_counter_delta")
        key = f"{hostname}:{direction}"
        min_delta = int(params.get("min_delta", 1))
        max_delta_raw = params.get("max_delta")
        max_delta = int(max_delta_raw) if max_delta_raw is not None else None
        if action == _ASSERT and min_delta < 0:
            raise ValueError(
                "rbb_srv6_counter_delta 'min_delta' must be non-negative for "
                f"an assert action, got {min_delta}"
            )
        if max_delta is not None and max_delta < min_delta:
            raise ValueError(
                "rbb_srv6_counter_delta 'max_delta' must be greater than or "
                f"equal to min_delta ({min_delta}), got {max_delta}"
            )
        reference_hostname = params.get("reference_hostname")
        reference_direction = params.get("reference_direction")
        min_reference_ratio = float(params.get("min_reference_ratio", 0.0))
        if not math.isfinite(min_reference_ratio) or min_reference_ratio < 0:
            raise ValueError(
                "rbb_srv6_counter_delta 'min_reference_ratio' must be a "
                "finite non-negative number"
            )
        if min_reference_ratio and not (
            reference_hostname and reference_direction
        ):
            raise ValueError(
                "reference_hostname and reference_direction are required when "
                "min_reference_ratio is set"
            )
        traffic_item = str(params.get("traffic_item") or "").strip()
        ixia_counter_field = str(params.get("ixia_counter_field") or "").strip()
        if bool(traffic_item) != bool(ixia_counter_field):
            raise ValueError(
                "traffic_item and ixia_counter_field must be supplied together"
            )
        if ixia_counter_field and ixia_counter_field not in {
            "tx_frames",
            "rx_frames",
            "tx_bytes",
            "rx_bytes",
        }:
            raise ValueError(
                "ixia_counter_field must be tx_frames, rx_frames, tx_bytes, "
                "or rx_bytes"
            )
        ixia_stats_cleared = params.get("ixia_stats_cleared", False)
        if not isinstance(ixia_stats_cleared, bool):
            raise ValueError("ixia_stats_cleared must be a boolean")
        if traffic_item and self.ixia is None:
            raise ValueError("IXIA correlation requires an IXIA session")

        driver = await async_get_device_driver(hostname)
        output = await driver.async_run_cmd_on_shell(counter_cmd) or ""
        value = self._extract(output, counter_regex)
        if value is None:
            raise TestCaseFailure(
                f"[{gate}] counter regex did not match output on {hostname}: "
                f"{counter_regex!r}"
            )

        if action == _SNAPSHOT:
            self._data[key] = value
            if traffic_item:
                sample_time = time.time()
                ixia_baseline = (
                    0
                    if ixia_stats_cleared
                    else self._ixia_counter(
                        self.ixia.get_latest_stats(since_time=sample_time),
                        traffic_item,
                        ixia_counter_field,
                    )
                )
                self._data[f"{key}:ixia_baseline"] = {
                    "traffic_item": traffic_item,
                    "counter_field": ixia_counter_field,
                    "value": ixia_baseline,
                }
                self._data[f"{key}:ixia_since_time"] = time.time()
            self.logger.info(
                f"{hostname} -- [{gate}] {direction} counter baseline={value}"
            )
            return

        if key in self._data:
            baseline = self._data[key]
        else:
            baseline = None
        if baseline is None:
            raise TestCaseFailure(
                f"[{gate}] no {direction} baseline recorded on {hostname} "
                f"(snapshot step must run before assert)"
            )
        delta = value - baseline
        self.logger.info(
            f"{hostname} -- [{gate}] {direction} counter now={value} "
            f"baseline={baseline} delta={delta} (min={min_delta}, "
            f"max={max_delta if max_delta is not None else 'unbounded'})"
        )
        if delta < min_delta:
            raise TestCaseFailure(
                f"[{gate}] selected {direction}-path counter delta on {hostname} was "
                f"{delta} (< required {min_delta}); expected traffic to "
                f"{direction} across the core"
            )
        if max_delta is not None and delta > max_delta:
            raise TestCaseFailure(
                f"[{gate}] selected {direction}-path counter delta on "
                f"{hostname} was {delta} (> allowed {max_delta}); traffic "
                "leaked onto an egress that must remain idle"
            )
        self._data[f"{key}:delta"] = delta

        if traffic_item:
            baseline_key = f"{key}:ixia_baseline"
            since_time_key = f"{key}:ixia_since_time"
            if baseline_key not in self._data or since_time_key not in self._data:
                raise TestCaseFailure(
                    f"[{gate}] no IXIA baseline recorded for "
                    f"{hostname}:{direction}"
                )
            ixia_baseline = self._data[baseline_key]
            if (
                not isinstance(ixia_baseline, dict)
                or ixia_baseline.get("traffic_item") != traffic_item
                or ixia_baseline.get("counter_field") != ixia_counter_field
            ):
                raise TestCaseFailure(
                    f"[{gate}] IXIA counter identity changed after the snapshot "
                    f"for {hostname}:{direction}"
                )
            ixia_current = self._ixia_counter(
                self.ixia.get_latest_stats(
                    since_time=float(self._data[since_time_key])
                ),
                traffic_item,
                ixia_counter_field,
            )
            ixia_baseline_value = int(ixia_baseline["value"])
            if ixia_current < ixia_baseline_value:
                raise TestCaseFailure(
                    f"[{gate}] IXIA {ixia_counter_field} moved backwards for "
                    f"{traffic_item!r}: baseline={ixia_baseline_value}, "
                    f"now={ixia_current}"
                )
            ixia_delta = ixia_current - ixia_baseline_value
            min_ixia_value = int(params.get("min_ixia_value", 1))
            if min_ixia_value < 1:
                raise ValueError("min_ixia_value must be positive")
            if ixia_delta < min_ixia_value:
                raise TestCaseFailure(
                    f"[{gate}] IXIA {ixia_counter_field} for {traffic_item!r} "
                    f"is {ixia_delta}, below required {min_ixia_value}"
                )
            tolerance_percent = float(params.get("tolerance_percent", 5.0))
            absolute_tolerance = int(params.get("absolute_tolerance", 256))
            allow_additional_dut_counts = params.get(
                "allow_additional_dut_counts", False
            )
            if (
                not math.isfinite(tolerance_percent)
                or not 0 <= tolerance_percent <= 100
                or absolute_tolerance < 0
            ):
                raise ValueError(
                    "tolerance_percent must be in [0, 100] and "
                    "absolute_tolerance must be non-negative"
                )
            if not isinstance(allow_additional_dut_counts, bool):
                raise ValueError("allow_additional_dut_counts must be a boolean")
            allowed = max(
                absolute_tolerance,
                math.ceil(ixia_delta * tolerance_percent / 100.0),
            )
            difference = abs(delta - ixia_delta)
            self.logger.info(
                f"{hostname} -- [{gate}] {direction} DUT delta={delta}; "
                f"IXIA {traffic_item}:{ixia_counter_field}={ixia_delta}; "
                f"difference={difference}, allowed={allowed}, "
                f"aggregate={allow_additional_dut_counts}"
            )
            insufficient = ixia_delta - delta > allowed
            if (
                insufficient
                if allow_additional_dut_counts
                else difference > allowed
            ):
                raise TestCaseFailure(
                    f"[{gate}] {direction} counter does not account for the "
                    f"injected traffic on {hostname}: DUT delta={delta}, IXIA "
                    f"{ixia_counter_field}={ixia_delta}, "
                    f"difference={difference}, allowed={allowed}"
                )

        if min_reference_ratio:
            reference_key = f"{reference_hostname}:{reference_direction}:delta"
            # _data can be BaseTask's prefixed shared-data view.  That view
            # implements membership and indexed lookup, while dict.get()
            # would read the wrapper's empty local dict instead of the shared
            # backing store.
            reference_delta = (
                self._data[reference_key]
                if reference_key in self._data
                else None
            )
            if reference_delta is None:
                raise TestCaseFailure(
                    f"[{gate}] no asserted reference delta recorded for "
                    f"{reference_hostname}:{reference_direction}"
                )
            required_delta = math.ceil(reference_delta * min_reference_ratio)
            ratio = delta / reference_delta
            self.logger.info(
                f"{hostname} -- [{gate}] {direction} delta={delta}; "
                f"reference={reference_delta} ratio={ratio:.6f} "
                f"(min_ratio={min_reference_ratio})"
            )
            if delta < required_delta:
                raise TestCaseFailure(
                    f"[{gate}] selected {direction}-path counter delta on "
                    f"{hostname} was {delta}, only {ratio:.6f} of the reference "
                    f"delta {reference_delta}; required at least "
                    f"{min_reference_ratio:.6f} ({required_delta})"
                )
