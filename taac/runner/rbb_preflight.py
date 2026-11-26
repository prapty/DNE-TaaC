# pyre-unsafe

"""Preflight checks for the OSS RBB SRv6 runner.

This module intentionally uses only the Python standard library and TAAC's
OSS-safe topology helpers. It runs inside the TAAC image before the test, so
adopter mistakes are reported without reserving IXIA ports or contacting a DUT.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import math
import os
import re
import stat
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path

from taac.ixia.ixnetwork_restpy_constants import (
    ALLOWED_IPV4_ADVERTISEMENTS,
    ALLOWED_IPV6_ADVERTISEMENTS,
)
from taac.runner.oss_exceptions import OSSConfigError
from taac.runner.oss_secrets import get_oss_dut_credentials, load_oss_secrets
from taac.testconfigs.routing.util.bgp_rbb_limits import (
    MAX_RBB_ADVERTISED_PREFIX_COUNT,
)

_MAX_INPUT_BYTES = 1024 * 1024
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_CREDENTIAL_ENV_NAMES = {
    "_TAAC_OSS_DUT_HOST_CREDENTIALS",
    "TAAC_SSH_USER",
    "TAAC_SSH_PASSWORD",
    "TAAC_IXIA_USERNAME",
    "TAAC_IXIA_PASSWORD",
}
_DEVICE_COLUMNS = 7
_CIRCUIT_COLUMNS = 10
_DOCUMENTATION_V4_NETWORKS = tuple(
    ipaddress.ip_network(prefix)
    for prefix in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
_DOCUMENTATION_V6_NETWORK = ipaddress.ip_network("2001:db8::/32")


def _regular_file(path: Path, description: str) -> None:
    try:
        file_stat = path.stat()
    except OSError as exc:
        raise OSSConfigError(f"Cannot access {description} '{path}': {exc}") from exc
    if not stat.S_ISREG(file_stat.st_mode):
        raise OSSConfigError(
            f"{description.capitalize()} is not a regular file: {path}"
        )
    if file_stat.st_size > _MAX_INPUT_BYTES:
        raise OSSConfigError(
            f"{description.capitalize()} '{path}' exceeds {_MAX_INPUT_BYTES} bytes"
        )


def _load_env_profile(path: Path) -> dict[str, str]:
    """Parse the deliberately small KEY=value subset used by docker --env-file."""

    _regular_file(path, "environment profile")
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise OSSConfigError(f"Cannot read environment profile '{path}'") from exc

    for line_number, raw_line in enumerate(lines, start=1):
        if "\x00" in raw_line:
            raise OSSConfigError(
                f"Environment profile '{path}' line {line_number} contains a NUL byte"
            )
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise OSSConfigError(
                f"Environment profile '{path}' line {line_number} must be KEY=value"
            )
        name, value = line.split("=", 1)
        name = name.strip()
        if not _ENV_NAME_RE.fullmatch(name):
            raise OSSConfigError(
                f"Environment profile '{path}' line {line_number} has an invalid name"
            )
        if name in values:
            raise OSSConfigError(
                f"Environment profile '{path}' defines '{name}' more than once"
            )
        if name in _CREDENTIAL_ENV_NAMES:
            raise OSSConfigError(
                f"Environment profile '{path}' must not contain credentials; "
                "use secrets.json or a secret-manager environment override"
            )
        values[name] = value
    return values


def _csv_rows(path: Path, expected_columns: int, description: str) -> list[list[str]]:
    _regular_file(path, description)
    rows: list[list[str]] = []
    try:
        with path.open("r", encoding="utf-8", newline="") as csv_stream:
            for line_number, row in enumerate(csv.reader(csv_stream), start=1):
                if not row or not any(value.strip() for value in row):
                    continue
                if row[0].lstrip().startswith("#"):
                    continue
                if len(row) != expected_columns:
                    raise OSSConfigError(
                        f"{description.capitalize()} '{path}' line {line_number} "
                        f"has {len(row)} columns; expected {expected_columns}"
                    )
                rows.append([value.strip() for value in row])
    except (OSError, UnicodeError, csv.Error) as exc:
        raise OSSConfigError(f"Cannot parse {description} '{path}'") from exc
    if not rows:
        raise OSSConfigError(f"{description.capitalize()} '{path}' has no data rows")
    return rows


def _require_values(names: Iterable[str]) -> None:
    missing = sorted(name for name in names if not os.environ.get(name, "").strip())
    if missing:
        raise OSSConfigError("Missing required setting(s): " + ", ".join(missing))


def _validate_dut_credentials(hostnames: Iterable[str], setup_option: str = "") -> None:
    for hostname in hostnames:
        username, password = get_oss_dut_credentials(hostname)
        missing = []
        if not username or not username.strip():
            missing.append("username")
        if not password:
            missing.append("password")
        if missing:
            raise OSSConfigError(
                f"Missing DUT SSH {', '.join(missing)} for configured DUT '{hostname}'"
            )
        if setup_option and username.strip() != "root":
            raise OSSConfigError(
                f"{setup_option} requires dut.username 'root' for every DUT "
                "because it writes system configuration and does not use a "
                f"sudo wrapper; credential for '{hostname}' is not root"
            )


def _is_endpoint_placeholder(value: str) -> bool:
    normalized = value.strip().lower()
    if not normalized or "<" in normalized or ">" in normalized:
        return True
    if normalized in {"changeme", "example", "localhost"} or normalized.endswith(
        (".example", ".example.com", ".example.net", ".example.org")
    ):
        return True
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError:
        return False
    if address.version == 4:
        return any(address in network for network in _DOCUMENTATION_V4_NETWORKS)
    return address in _DOCUMENTATION_V6_NETWORK


def _validate_device_info(path: Path, r1_host: str, r2_host: str) -> None:
    rows = _csv_rows(path, _DEVICE_COLUMNS, "device-info CSV")
    devices: dict[str, Sequence[str]] = {}
    for row in rows:
        hostname = row[0].lower()
        if hostname == "hostname":
            raise OSSConfigError(
                f"Device-info CSV '{path}' must not contain an uncommented header"
            )
        if not hostname:
            raise OSSConfigError(f"Device-info CSV '{path}' contains an empty hostname")
        if hostname in devices:
            raise OSSConfigError(
                f"Device-info CSV '{path}' contains duplicate hostname '{row[0]}'"
            )
        devices[hostname] = row

    for hostname in (r1_host, r2_host):
        row = devices.get(hostname.lower())
        if row is None:
            raise OSSConfigError(
                f"Device-info CSV '{path}' has no row for configured DUT '{hostname}'"
            )
        if row[5].upper() != "FBOSS":
            raise OSSConfigError(
                f"Device-info CSV '{path}' must identify DUT '{hostname}' as FBOSS"
            )


def _validate_circuit_shape(path: Path) -> None:
    rows = _csv_rows(path, _CIRCUIT_COLUMNS, "circuit-info CSV")
    for row in rows:
        if row[0].lower() == "hostname":
            raise OSSConfigError(
                f"Circuit-info CSV '{path}' must not contain an uncommented header"
            )
        if not row[0] or not row[1] or not row[4] or not row[5]:
            raise OSSConfigError(
                f"Circuit-info CSV '{path}' contains a row without both endpoints"
            )


_RBB_SUITES = frozenset(
    (
        "base",
        "state-audit",
        "named-nhg-lifecycle",
        "traffic-foundation",
        "core-ecmp",
        "dual-stack-traffic",
        "bgp-policy-lifecycle",
        "tail-decap",
        "mysid-validation",
        "srv6-wire",
        "resilience",
        "monitoring",
    )
)


def _validate_resilience_inputs() -> None:
    """Validate optional resilience settings before contacting the lab."""

    core_index = os.environ.get("TAAC_RBB_RESILIENCE_CORE_PC_INDEX", "").strip()
    if core_index:
        try:
            parsed_index = int(core_index)
        except ValueError as exc:
            raise OSSConfigError(
                "TAAC_RBB_RESILIENCE_CORE_PC_INDEX must be a non-negative integer"
            ) from exc
        if parsed_index < 0:
            raise OSSConfigError(
                "TAAC_RBB_RESILIENCE_CORE_PC_INDEX must be a non-negative integer"
            )

    min_share_name = "TAAC_RBB_RESILIENCE_MIN_SELECTED_PATH_SHARE_PCT"
    min_share = os.environ.get(min_share_name, "").strip()
    if min_share:
        try:
            parsed_share = float(min_share)
        except ValueError as exc:
            raise OSSConfigError(
                f"{min_share_name} must be finite and in (0, 100]"
            ) from exc
        if not math.isfinite(parsed_share) or not 0 < parsed_share <= 100:
            raise OSSConfigError(
                f"{min_share_name} must be finite and in (0, 100]"
            )

    max_loss_name = "TAAC_RBB_RESILIENCE_MAX_LOSS_PCT"
    max_loss = os.environ.get(max_loss_name, "").strip()
    if max_loss:
        try:
            parsed_loss = float(max_loss)
        except ValueError as exc:
            raise OSSConfigError(
                f"{max_loss_name} must be finite and in [0, 100]"
            ) from exc
        if not math.isfinite(parsed_loss) or not 0 <= parsed_loss <= 100:
            raise OSSConfigError(
                f"{max_loss_name} must be finite and in [0, 100]"
            )


def _validate_optional_integer(
    name: str, *, minimum: int, maximum: int | None = None
) -> None:
    raw_value = os.environ.get(name)
    if raw_value is None:
        return
    try:
        value = int(raw_value.strip())
    except ValueError as exc:
        raise OSSConfigError(f"{name} must be an integer") from exc
    if value < minimum or (maximum is not None and value > maximum):
        if maximum is None:
            requirement = f"at least {minimum}"
        else:
            requirement = f"in {minimum}..{maximum}"
        raise OSSConfigError(f"{name} must be an integer {requirement}")


def _validate_traffic_foundation_inputs() -> None:
    """Validate optional traffic tuning before importing the test factory."""

    _validate_optional_integer("TAAC_RBB_EDGE_BANDWIDTH_GBPS", minimum=1)
    _validate_optional_integer(
        "TAAC_RBB_TRAFFIC_LINE_RATE", minimum=1, maximum=100
    )
    _validate_optional_integer("TAAC_RBB_TRAFFIC_FRAME_SIZE", minimum=64)
    _validate_optional_integer("TAAC_RBB_TRAFFIC_SAMPLE_SECONDS", minimum=1)
    _validate_optional_integer("TAAC_RBB_TRAFFIC_DRAIN_SECONDS", minimum=1)
    _validate_optional_integer(
        "TAAC_RBB_TRAFFIC_RATE_TOLERANCE_PCT", minimum=1, maximum=100
    )
    _validate_optional_integer(
        "TAAC_RBB_COUNTER_ABSOLUTE_TOLERANCE", minimum=1
    )

    name = "TAAC_RBB_COUNTER_TOLERANCE_PCT"
    raw_value = os.environ.get(name)
    if raw_value is None:
        return
    try:
        value = float(raw_value.strip())
    except ValueError as exc:
        raise OSSConfigError(f"{name} must be finite and in [0, 100]") from exc
    if not math.isfinite(value) or not 0 <= value <= 100:
        raise OSSConfigError(f"{name} must be finite and in [0, 100]")


def _validate_dual_stack_inputs() -> None:
    """Validate the optional IPv4 companion knobs before factory import."""
    for name, minimum, maximum in (
        ("TAAC_RBB_IXIA_EDGE_PREFIX_MASK_V4", 1, 32),
        ("TAAC_RBB_IXIA_HEAD_PREFIX_LEN_V4", 1, 32),
        ("TAAC_RBB_IXIA_TAIL_PREFIX_LEN_V4", 1, 32),
        ("TAAC_RBB_IXIA_HEAD_PREFIX_COUNT_V4", 1, MAX_RBB_ADVERTISED_PREFIX_COUNT),
        ("TAAC_RBB_IXIA_TAIL_PREFIX_COUNT_V4", 1, MAX_RBB_ADVERTISED_PREFIX_COUNT),
    ):
        _validate_optional_integer(name, minimum=minimum, maximum=maximum)
    line_rate = int(os.environ.get("TAAC_RBB_TRAFFIC_LINE_RATE", "10"))
    if 2 * line_rate > 100:
        raise OSSConfigError(
            "dual-stack TC-15 requires 2 * TAAC_RBB_TRAFFIC_LINE_RATE <= 100 "
            "on each IXIA source port"
        )


def _validate_core_ecmp_inputs() -> None:
    """Validate Open/R metric and per-path traffic evidence knobs."""
    maximum = (1 << 31) - 1
    _validate_optional_integer(
        "TAAC_RBB_OPENR_PREFERRED_METRIC", minimum=1, maximum=maximum
    )
    _validate_optional_integer(
        "TAAC_RBB_OPENR_STANDBY_METRIC", minimum=1, maximum=maximum
    )
    try:
        preferred = int(os.environ.get("TAAC_RBB_OPENR_PREFERRED_METRIC", "10"))
        standby = int(os.environ.get("TAAC_RBB_OPENR_STANDBY_METRIC", "1000"))
    except ValueError:
        # _validate_optional_integer has already produced the precise error.
        return
    if standby <= preferred:
        raise OSSConfigError(
            "TAAC_RBB_OPENR_STANDBY_METRIC must be greater than "
            "TAAC_RBB_OPENR_PREFERRED_METRIC"
        )

    name = "TAAC_RBB_CORE_ECMP_MIN_PATH_SHARE_PCT"
    raw = os.environ.get(name)
    if raw is None:
        return
    try:
        share = float(raw.strip())
    except ValueError as exc:
        raise OSSConfigError(f"{name} must be finite and in (0, 100]") from exc
    if not math.isfinite(share) or not 0 < share <= 100:
        raise OSSConfigError(f"{name} must be finite and in (0, 100]")


def _advertised_ipv4_range(
    *, start: str, prefix_length: str, prefix_count: str, label: str
) -> tuple[ipaddress.IPv4Network, int, int]:
    try:
        advertised_start = ipaddress.ip_address(start)
        length = int(prefix_length)
        count = int(prefix_count)
        advertised = ipaddress.ip_network(f"{advertised_start}/{length}", strict=False)
    except ValueError as exc:
        raise OSSConfigError(
            f"The IXIA {label} IPv4-prefix contract is invalid"
        ) from exc
    if not isinstance(advertised, ipaddress.IPv4Network):
        raise OSSConfigError(f"The IXIA {label} IPv4-prefix contract must use IPv4")
    if not 1 <= count <= MAX_RBB_ADVERTISED_PREFIX_COUNT:
        raise OSSConfigError(
            f"The IXIA {label} IPv4-prefix count must be in 1.."
            f"{MAX_RBB_ADVERTISED_PREFIX_COUNT}"
        )
    if advertised_start != advertised.network_address:
        raise OSSConfigError(
            f"TAAC_RBB_IXIA_{label.upper()}_PREFIX_V4 must be the network address"
        )
    last_address = (
        int(advertised.network_address) + count * advertised.num_addresses - 1
    )
    if last_address > (1 << 32) - 1:
        raise OSSConfigError(f"The IXIA {label} IPv4-prefix range exceeds IPv4 space")
    return advertised, count, last_address


def _validate_dual_stack_contract(
    *,
    head_v6: ipaddress.IPv6Network,
    head_v6_last: int,
    tail_v6: ipaddress.IPv6Network,
    tail_v6_last: int,
) -> None:
    head, _, head_last = _advertised_ipv4_range(
        start=os.environ.get("TAAC_RBB_IXIA_HEAD_PREFIX_V4", "10.100.75.128"),
        prefix_length=os.environ.get("TAAC_RBB_IXIA_HEAD_PREFIX_LEN_V4", "32"),
        prefix_count=os.environ.get("TAAC_RBB_IXIA_HEAD_PREFIX_COUNT_V4", "1"),
        label="head",
    )
    tail, _, tail_last = _advertised_ipv4_range(
        start=os.environ.get("TAAC_RBB_IXIA_TAIL_PREFIX_V4", "10.100.75.192"),
        prefix_length=os.environ.get("TAAC_RBB_IXIA_TAIL_PREFIX_LEN_V4", "32"),
        prefix_count=os.environ.get("TAAC_RBB_IXIA_TAIL_PREFIX_COUNT_V4", "1"),
        label="tail",
    )
    if (
        int(head.network_address) <= tail_last
        and int(tail.network_address) <= head_last
    ):
        raise OSSConfigError(
            "IXIA head and tail IPv4 advertised pools must not overlap"
        )
    skip_allowlist = os.environ.get(
        "TAAC_RBB_SKIP_ADVERTISED_PREFIXES_CHECK", ""
    ).lower() in ("1", "true", "yes")
    if not skip_allowlist:
        for label, pool, pool_last in (
            ("head", head, head_last),
            ("tail", tail, tail_last),
        ):
            last = ipaddress.IPv4Address(pool_last)
            if not any(
                pool.network_address in allowed and last in allowed
                for allowed in ALLOWED_IPV4_ADVERTISEMENTS
            ):
                raise OSSConfigError(
                    f"IXIA {label} IPv4 advertised pool is outside TAAC's "
                    "IXIA advertisement allowlist; use an allowlisted range "
                    "or explicitly set "
                    "TAAC_RBB_SKIP_ADVERTISED_PREFIXES_CHECK=1 for an owned "
                    "isolated-lab prefix"
                )

    try:
        mask = int(os.environ.get("TAAC_RBB_IXIA_EDGE_PREFIX_MASK_V4", "30"))
    except ValueError as exc:
        raise OSSConfigError(
            "TAAC_RBB_IXIA_EDGE_PREFIX_MASK_V4 must be an integer"
        ) from exc
    if not 1 <= mask <= 32:
        raise OSSConfigError("TAAC_RBB_IXIA_EDGE_PREFIX_MASK_V4 must be in 1..32")
    defaults = {
        "r1": ("10.100.75.2", "10.100.75.1"),
        "r2": ("10.100.75.6", "10.100.75.5"),
    }
    edge_networks: list[tuple[str, ipaddress.IPv4Network]] = []
    for role, (default_peer, default_gateway) in defaults.items():
        upper = role.upper()
        try:
            peer = ipaddress.ip_interface(
                f"{os.environ.get(f'TAAC_RBB_IXIA_{upper}_EDGE_V4', default_peer)}/{mask}"
            )
            gateway = ipaddress.ip_interface(
                f"{os.environ.get(f'TAAC_RBB_IXIA_{upper}_EDGE_GW_V4', default_gateway)}/{mask}"
            )
        except ValueError as exc:
            raise OSSConfigError(
                f"The IXIA {upper} IPv4 edge contract is invalid"
            ) from exc
        if not isinstance(peer, ipaddress.IPv4Interface) or not isinstance(
            gateway, ipaddress.IPv4Interface
        ):
            raise OSSConfigError(f"The IXIA {upper} IPv4 edge must use IPv4")
        if peer.network != gateway.network or peer.ip == gateway.ip:
            raise OSSConfigError(
                f"IXIA {upper} IPv4 peer and gateway must be distinct addresses "
                "in one subnet"
            )
        edge_networks.append((upper, peer.network))
    for label, pool, pool_last in (
        ("head", head, head_last),
        ("tail", tail, tail_last),
    ):
        for role, edge_network in edge_networks:
            if (
                int(pool.network_address) <= int(edge_network.broadcast_address)
                and int(edge_network.network_address) <= pool_last
            ):
                raise OSSConfigError(
                    f"IXIA {label} IPv4 advertised pool must not overlap the "
                    f"{role} edge subnet"
                )

    try:
        mask6 = int(os.environ.get("TAAC_RBB_IXIA_EDGE_MASK", "64"))
    except ValueError as exc:
        raise OSSConfigError("TAAC_RBB_IXIA_EDGE_MASK must be an integer") from exc
    if not 1 <= mask6 <= 128:
        raise OSSConfigError("TAAC_RBB_IXIA_EDGE_MASK must be in 1..128")
    defaults6 = {
        "r1": ("2001:db8:a:3::2", "2001:db8:a:3::1"),
        "r2": ("2001:db8:a:10::2", "2001:db8:a:10::1"),
    }
    edge_networks6: list[tuple[str, ipaddress.IPv6Network]] = []
    for role, (default_peer, default_gateway) in defaults6.items():
        upper = role.upper()
        try:
            peer = ipaddress.ip_interface(
                f"{os.environ.get(f'TAAC_RBB_IXIA_{upper}_EDGE_V6', default_peer)}/{mask6}"
            )
            gateway = ipaddress.ip_interface(
                f"{os.environ.get(f'TAAC_RBB_IXIA_{upper}_EDGE_GW_V6', default_gateway)}/{mask6}"
            )
        except ValueError as exc:
            raise OSSConfigError(
                f"The IXIA {upper} IPv6 edge contract is invalid"
            ) from exc
        if not isinstance(peer, ipaddress.IPv6Interface) or not isinstance(
            gateway, ipaddress.IPv6Interface
        ):
            raise OSSConfigError(f"The IXIA {upper} IPv6 edge must use IPv6")
        if peer.network != gateway.network or peer.ip == gateway.ip:
            raise OSSConfigError(
                f"IXIA {upper} IPv6 peer and gateway must be distinct addresses "
                "in one subnet"
            )
        edge_networks6.append((upper, peer.network))
    for label, pool, pool_last in (
        ("head", head_v6, head_v6_last),
        ("tail", tail_v6, tail_v6_last),
    ):
        for role, edge_network in edge_networks6:
            if (
                int(pool.network_address) <= int(edge_network.broadcast_address)
                and int(edge_network.network_address) <= pool_last
            ):
                raise OSSConfigError(
                    f"IXIA {label} IPv6 advertised pool must not overlap the "
                    f"{role} edge subnet"
                )


def _advertised_ipv6_range(
    *,
    start: str,
    prefix_length: str,
    prefix_count: str,
    label: str,
) -> tuple[ipaddress.IPv6Network, int, int]:
    """Validate one adjacent IXIA IPv6 prefix range."""
    try:
        advertised_start = ipaddress.ip_address(start)
        length = int(prefix_length)
        count = int(prefix_count)
        advertised = ipaddress.ip_network(f"{advertised_start}/{length}", strict=False)
    except ValueError as exc:
        raise OSSConfigError(f"The IXIA {label}-prefix contract is not valid") from exc
    if not isinstance(advertised, ipaddress.IPv6Network):
        raise OSSConfigError(f"The IXIA {label}-prefix contract must use IPv6")
    if count < 1:
        raise OSSConfigError(f"The IXIA {label}-prefix count must be positive")
    if count > MAX_RBB_ADVERTISED_PREFIX_COUNT:
        raise OSSConfigError(
            f"The IXIA {label}-prefix count must not exceed "
            f"{MAX_RBB_ADVERTISED_PREFIX_COUNT}"
        )
    if advertised_start != advertised.network_address:
        raise OSSConfigError(
            f"TAAC_RBB_IXIA_{label.upper()}_PREFIX must be the network address "
            f"for TAAC_RBB_IXIA_{label.upper()}_PREFIX_LEN"
        )
    last_address = (
        int(advertised.network_address) + count * advertised.num_addresses - 1
    )
    if last_address > (1 << 128) - 1:
        raise OSSConfigError(f"The IXIA {label}-prefix range exceeds IPv6 space")
    return advertised, count, last_address


def _validate_traffic_contract(suite: str) -> None:
    if suite == "bgp-policy-lifecycle":
        # This suite owns fixed, non-overlapping documentation prefixes rather
        # than the generic head/tail route pools validated below.
        return
    if suite == "named-nhg-lifecycle":
        try:
            prefix = ipaddress.ip_network(
                os.environ.get(
                    "TAAC_RBB_RECURSIVE_ROUTE_TEST_PREFIX", "2001:db8:ff01::/64"
                ),
                strict=True,
            )
        except ValueError as exc:
            raise OSSConfigError(
                "TAAC_RBB_RECURSIVE_ROUTE_TEST_PREFIX must be canonical"
            ) from exc
        if prefix.version != 6:
            raise OSSConfigError(
                "TAAC_RBB_RECURSIVE_ROUTE_TEST_PREFIX must use IPv6"
            )
        skip_allowlist = os.environ.get(
            "TAAC_RBB_SKIP_ADVERTISED_PREFIXES_CHECK", ""
        ).lower() in ("1", "true", "yes")
        if not skip_allowlist and not any(
            prefix.subnet_of(allowed) for allowed in ALLOWED_IPV6_ADVERTISEMENTS
        ):
            raise OSSConfigError(
                "TAAC_RBB_RECURSIVE_ROUTE_TEST_PREFIX is outside TAAC's IXIA "
                "advertisement allowlist; use an allowlisted range or set "
                "TAAC_RBB_SKIP_ADVERTISED_PREFIXES_CHECK=1 for an owned "
                "isolated-lab prefix"
            )
        return
    try:
        advertised, count, tail_last = _advertised_ipv6_range(
            start=os.environ["TAAC_RBB_IXIA_TAIL_PREFIX"],
            prefix_length=os.environ["TAAC_RBB_IXIA_TAIL_PREFIX_LEN"],
            prefix_count=os.environ["TAAC_RBB_IXIA_TAIL_PREFIX_COUNT"],
            label="tail",
        )
        steered = ipaddress.ip_network(os.environ["TAAC_RBB_TAIL_PREFIX"], strict=True)
    except KeyError as exc:
        raise OSSConfigError("The IXIA tail-prefix contract is not valid") from exc
    except ValueError as exc:
        raise OSSConfigError("The IXIA tail-prefix contract is not valid") from exc
    if steered.version != 6:
        raise OSSConfigError("The IXIA tail-prefix contract must use IPv6")

    if suite in ("traffic-foundation", "core-ecmp", "dual-stack-traffic"):
        head, _, head_last = _advertised_ipv6_range(
            start=os.environ.get("TAAC_RBB_IXIA_HEAD_PREFIX", "2001:db8:feed::"),
            prefix_length=os.environ.get("TAAC_RBB_IXIA_HEAD_PREFIX_LEN", "64"),
            prefix_count=os.environ.get("TAAC_RBB_IXIA_HEAD_PREFIX_COUNT", "1"),
            label="head",
        )
        tail_start = int(advertised.network_address)
        head_start = int(head.network_address)
        if tail_start <= head_last and head_start <= tail_last:
            raise OSSConfigError("IXIA head and tail advertised pools must not overlap")
        if suite == "dual-stack-traffic":
            _validate_dual_stack_contract(
                head_v6=head,
                head_v6_last=head_last,
                tail_v6=advertised,
                tail_v6_last=tail_last,
            )
        return

    if advertised != steered or count != 1:
        raise OSSConfigError(
            "TAAC_RBB_TAIL_PREFIX must equal the single prefix advertised by IXIA"
        )


def run_preflight(
    config_dir: Path,
    *,
    with_traffic: bool,
    setup_duts: bool = False,
    setup_dut_edges: bool = False,
    suite: str = "base",
) -> tuple[str, str]:
    """Validate local inputs and return the configured DUT names."""

    if suite not in _RBB_SUITES:
        raise OSSConfigError(f"Unknown RBB suite {suite!r}")
    config_dir = config_dir.expanduser().resolve()
    if not config_dir.is_dir():
        raise OSSConfigError(f"Configuration directory does not exist: {config_dir}")

    profile_path = config_dir / "rbb.env"
    secrets_path = config_dir / "secrets.json"
    device_path = config_dir / "device_info.csv"
    circuit_path = config_dir / "circuit_info.csv"

    if profile_path.exists() or profile_path.is_symlink():
        profile = _load_env_profile(profile_path)
        for name, value in profile.items():
            # Matches docker/run_taac_docker.sh: an explicitly exported host value
            # has precedence over the non-secret profile.
            os.environ.setdefault(name, value)

    if suite == "resilience":
        _validate_resilience_inputs()
    elif suite in (
        "traffic-foundation", "core-ecmp", "dual-stack-traffic", "monitoring"
    ):
        _validate_traffic_foundation_inputs()
        if suite == "core-ecmp":
            _validate_core_ecmp_inputs()
        elif suite == "dual-stack-traffic":
            _validate_dual_stack_inputs()

    # Both local files are convenience inputs, not required interfaces. This
    # keeps the wrapper usable in CI and in organizations that inject settings
    # and credentials through their own environment/secret manager.
    if secrets_path.exists() or secrets_path.is_symlink():
        load_oss_secrets(str(secrets_path))
    required = {
        "TAAC_RBB_R1_HOST",
        "TAAC_RBB_R2_HOST",
    }
    if with_traffic:
        required.update(
            {
                "TAAC_RBB_IXIA_CHASSIS",
                "TAAC_IXIA_API_SERVER",
                "TAAC_IXIA_USERNAME",
                "TAAC_IXIA_PASSWORD",
            }
        )
    if suite == "mysid-validation":
        required.add("TAAC_RBB_R2_MAC")
        if suite != "named-nhg-lifecycle":
            required.update(
                {
                    "TAAC_RBB_IXIA_TAIL_PREFIX",
                    "TAAC_RBB_IXIA_TAIL_PREFIX_LEN",
                    "TAAC_RBB_IXIA_TAIL_PREFIX_COUNT",
                    "TAAC_RBB_TAIL_PREFIX",
                }
            )
    _require_values(required)
    if setup_dut_edges and not with_traffic:
        raise OSSConfigError("--setup-dut-edges requires --with-traffic")
    if setup_duts and with_traffic and not setup_dut_edges:
        raise OSSConfigError("fresh-image traffic requires --setup-dut-edges")
    r1_host = os.environ["TAAC_RBB_R1_HOST"].strip()
    r2_host = os.environ["TAAC_RBB_R2_HOST"].strip()
    if r1_host.lower() == r2_host.lower():
        raise OSSConfigError("TAAC_RBB_R1_HOST and TAAC_RBB_R2_HOST must differ")
    for name, value in (
        ("TAAC_RBB_R1_HOST", r1_host),
        ("TAAC_RBB_R2_HOST", r2_host),
    ):
        if _is_endpoint_placeholder(value):
            raise OSSConfigError(f"Replace the placeholder value for {name}")

    setup_option = "--suite srv6-wire" if suite == "srv6-wire" else ""
    if setup_duts or setup_dut_edges:
        setup_option = "--setup-duts" if setup_duts else "--setup-dut-edges"
    _validate_dut_credentials((r1_host, r2_host), setup_option)

    if with_traffic:
        for name in ("TAAC_RBB_IXIA_CHASSIS", "TAAC_IXIA_API_SERVER"):
            if _is_endpoint_placeholder(os.environ[name]):
                raise OSSConfigError(f"Replace the placeholder value for {name}")
        _validate_traffic_contract(suite)

    _validate_device_info(device_path, r1_host, r2_host)
    _validate_circuit_shape(circuit_path)

    # Reuse the qualification's topology builder so --check and the live run
    # enforce one wiring contract. Import only after applying the profile,
    # because the RBB constants intentionally resolve environment overrides at
    # module import time.
    try:
        from taac.testconfigs.routing.util.bgp_rbb_topology import load_rbb_topology

        topology = load_rbb_topology(
            r1_host=r1_host,
            r2_host=r2_host,
            circuit_info_path=str(circuit_path),
            ixia_chassis=os.environ.get("TAAC_RBB_IXIA_CHASSIS", ""),
            allow_placeholder=False,
            require_ixia=with_traffic,
        )
        if suite == "named-nhg-lifecycle":
            from taac.testconfigs.routing.util.bgp_rbb_named_nhg_profiles import (
                build_rbb_named_nhg_profiles,
            )
            from taac.testconfigs.routing.util.bgp_rbb_recursive_route_profiles import (
                RECURSIVE_ROUTE_PROFILE,
            )

            build_rbb_named_nhg_profiles(topology)
            # Import-time construction validates TC-01's isolated prefix and
            # recursive loopback against the complete RBB address plan.
            if RECURSIVE_ROUTE_PROFILE.testplan_id != "phase2:TC-01":
                raise ValueError("invalid recursive-route profile")
        elif suite in ("core-ecmp", "srv6-wire"):
            from taac.testconfigs.routing.util.bgp_rbb_core_ecmp_profiles import (
                validate_core_ecmp_topology,
            )

            validate_core_ecmp_topology(topology)
        elif suite == "bgp-policy-lifecycle":
            from taac.testconfigs.routing.util.bgp_rbb_policy_profiles import (
                BGP_POLICY_PROFILES,
            )

            if len(BGP_POLICY_PROFILES) != 4:
                raise ValueError("invalid BGP policy lifecycle profile catalog")
        if setup_duts or setup_dut_edges:
            from taac.testconfigs.routing.util import bgp_rbb_constants as C
            from taac.testconfigs.routing.util.bgp_rbb_bootstrap_config import (
                validate_bootstrap_device_paths,
                validate_bootstrap_topology,
            )

            config_paths = [C.AGENT_CONFIG_PATH, C.BGP_CONFIG_PATH]
            if setup_duts:
                config_paths.extend(
                    (
                        C.OPENR_CONFIG_PATH,
                        C.BGP_POLICY_PATH,
                        C.BOOTSTRAP_STATE_PATH,
                    )
                )
            validate_bootstrap_device_paths(config_paths)
        if setup_duts:
            validate_bootstrap_topology(topology)
    except ValueError as exc:
        raise OSSConfigError(str(exc)) from exc

    return r1_host, r2_host


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate an OSS RBB SRv6 lab profile")
    parser.add_argument("--config-dir", required=True)
    parser.add_argument("--with-traffic", action="store_true")
    parser.add_argument("--setup-duts", action="store_true")
    parser.add_argument("--setup-dut-edges", action="store_true")
    parser.add_argument("--suite", choices=sorted(_RBB_SUITES), default="base")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _argument_parser().parse_args(argv)
    try:
        r1_host, r2_host = run_preflight(
            Path(args.config_dir),
            with_traffic=args.with_traffic,
            setup_duts=args.setup_duts,
            setup_dut_edges=args.setup_dut_edges,
            suite=args.suite,
        )
    except OSSConfigError as exc:
        print(f"Configuration check failed: {exc}", file=sys.stderr)
        return 1

    mode = "live IXIA traffic" if args.with_traffic else "device path (no IXIA)"
    if args.setup_duts:
        mode += ", temporary DUT bootstrap"
    if args.setup_dut_edges:
        mode += ", temporary DUT-edge setup"
    print(f"Configuration check passed: {Path(args.config_dir).resolve()}")
    print(f"Mode: {mode}")
    print(f"DUTs: {r1_host}, {r2_host}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
