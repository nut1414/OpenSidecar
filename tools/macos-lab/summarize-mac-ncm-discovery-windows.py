#!/usr/bin/env python3
"""Aggregate allowlisted fields from sanitized Mac USB snapshot JSON files.

This summarizes repeated Mac-local NCM/link discovery observations. It never
copies arbitrary input fields, property values, host identifiers, or log text.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import json
import re
import sys
from pathlib import Path
from typing import Any


WINDOW_LABEL = re.compile(r"mac-window-(?:0[1-9]|[1-9][0-9]{1,2})\Z")
TIMESTAMP = re.compile(
    r"(?P<whole>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<fraction>\d{1,9}))?"
    r"(?P<zone>Z|[+-]\d{2}:?\d{2})\Z"
)
SERVICES = ("companion", "rdlink", "remoted")
MAX_SNAPSHOTS = 32
MAX_COUNT = 1_000_000


def _count(value: Any, maximum: int = MAX_COUNT) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 0 <= value <= maximum else None


def _parse_timestamp(value: str) -> datetime:
    match = TIMESTAMP.fullmatch(value)
    if match is None:
        raise ValueError
    fraction = match.group("fraction")
    # Python's fromisoformat accepts fractional seconds at three or six digits,
    # but Mac snapshots can contain any precision. Normalize to microseconds;
    # excess sub-microsecond digits do not affect the report's ordering scope.
    normalized_fraction = (fraction[:6].ljust(6, "0") if fraction else "")
    zone = match.group("zone")
    if zone == "Z":
        zone = "+00:00"
    normalized = match.group("whole")
    if normalized_fraction:
        normalized += "." + normalized_fraction
    normalized += zone
    return datetime.fromisoformat(normalized)


def _boolean_observation_counts(
    rows: list[dict[str, Any]], field: str,
) -> dict[str, int]:
    values = [row[field] for row in rows]
    return {
        "observed_true_count": sum(value is True for value in values),
        "observed_false_count": sum(value is False for value in values),
        "unknown_count": sum(value is None for value in values),
    }


def _read_snapshot(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8-sig") as stream:
        document = json.load(stream)
    if not isinstance(document, dict):
        raise ValueError
    result = document.get("sanitized_result", document)
    if not isinstance(result, dict):
        raise ValueError
    capture = result.get("capture")
    if not isinstance(capture, dict):
        raise ValueError
    label = capture.get("attachment_window")
    observed_at = capture.get("observed_at")
    status = result.get("status")
    if (capture.get("host_os") != "macos" or
            not isinstance(label, str) or not WINDOW_LABEL.fullmatch(label) or
            not isinstance(observed_at, str) or
            status not in {"complete", "partial"} or
            capture.get("status") != status or
            type(capture.get("target_count")) is not int or
            capture.get("target_count") != 1 or
            capture.get("target_count_source") != "macos_ioregistry_io_usb_plane"):
        raise ValueError
    timestamp = _parse_timestamp(observed_at)
    if timestamp.tzinfo is None:
        raise ValueError
    active = _count(result.get("active_configuration"), 255)
    config_count = _count(result.get("configuration_count"), 255)
    if active is None or config_count is None:
        raise ValueError

    inventory = result.get("descriptor_property_inventory")
    service_inventory = (
        inventory.get("io_service_device_tree")
        if isinstance(inventory, dict) else None
    )
    descriptor_count = _count(
        service_inventory.get("descriptor_named_property_count")
        if isinstance(service_inventory, dict) else None
    )
    binary_count = _count(
        service_inventory.get("binary_property_count")
        if isinstance(service_inventory, dict) else None
    )
    raw_links = result.get("ipad_ncm_network_links")
    if not isinstance(raw_links, list) or len(raw_links) > 16:
        raise ValueError
    links: list[dict[str, Any]] = []
    link_numbers: set[int] = set()
    for raw in raw_links:
        if not isinstance(raw, dict):
            raise ValueError
        number = _count(raw.get("ncm_data_interface"), 255)
        if number is None:
            raise ValueError
        if number in link_numbers:
            raise ValueError
        link_numbers.add(number)
        join_status = raw.get("ncm_interface_join_status")
        if join_status not in {
            "unique_same_tree_object", "ambiguous_same_tree_object",
            "no_matching_interface_in_selected_device_tree",
        }:
            join_status = "unknown"
        adds = raw.get("bonjour_add_events")
        browse = raw.get("browse_status_by_service")
        safe_services: dict[str, dict[str, Any]] = {}
        for service in SERVICES:
            service_adds = _count(
                adds.get(service) if isinstance(adds, dict) else None
            )
            browse_status = (
                browse.get(service) if isinstance(browse, dict) else None
            )
            if not isinstance(browse_status, str) or browse_status not in {
                "window_elapsed", "unexpected_output", "missing_startup",
                "process_exited_early", "command_error", "error", "output_limit",
                "forced_termination",
            }:
                browse_status = "unknown"
            safe_services[service] = {
                "add_events": service_adds,
                "browse_status": browse_status,
            }
        links.append({
            "interface": number,
            "join_status": join_status,
            "up": raw.get("up") if isinstance(raw.get("up"), bool) else None,
            "running": raw.get("running") if isinstance(raw.get("running"), bool) else None,
            "link_local_ipv6": raw.get("link_local_ipv6") if isinstance(raw.get("link_local_ipv6"), bool) else None,
            "ipv4_present": raw.get("ipv4_present") if isinstance(raw.get("ipv4_present"), bool) else None,
            "services": safe_services,
        })

    return {
        "label": label,
        "observed_at": timestamp.isoformat(),
        "status": status,
        "configuration_count": config_count,
        "active_configuration": active,
        "descriptor_property_count": descriptor_count,
        "binary_property_count": binary_count,
        "links": links,
    }


def summarize(paths: list[Path]) -> dict[str, Any]:
    if not 2 <= len(paths) <= MAX_SNAPSHOTS:
        raise ValueError
    captures = [_read_snapshot(path) for path in paths]
    labels = [capture["label"] for capture in captures]
    if len(set(labels)) != len(labels):
        raise ValueError
    captures.sort(key=lambda capture: _parse_timestamp(capture["observed_at"]))

    interface_numbers = sorted({
        link["interface"] for capture in captures for link in capture["links"]
    })
    interfaces: list[dict[str, Any]] = []
    for number in interface_numbers:
        rows = [
            link for capture in captures for link in capture["links"]
            if link["interface"] == number
        ]
        services: dict[str, dict[str, Any]] = {}
        for service in SERVICES:
            events = [row["services"][service]["add_events"] for row in rows]
            statuses = [row["services"][service]["browse_status"] for row in rows]
            services[service] = {
                "capture_windows_with_add_events": sum(
                    count is not None and count > 0 for count in events
                ),
                "add_event_count_unknown_windows": sum(
                    count is None for count in events
                ),
                "add_event_count": (
                    sum(events) if all(count is not None for count in events) else None
                ),
                "partial_or_unexpected_capture_windows": sum(
                    status != "window_elapsed"
                    for status in statuses
                ),
            }
        interfaces.append({
            "ncm_data_interface": number,
            "link_capture_count": len(rows),
            "unique_same_tree_join_count": sum(
                row["join_status"] == "unique_same_tree_object" for row in rows
            ),
            "nonunique_same_tree_join_count": sum(
                row["join_status"] in {
                    "ambiguous_same_tree_object",
                    "no_matching_interface_in_selected_device_tree",
                } for row in rows
            ),
            "unknown_same_tree_join_count": sum(
                row["join_status"] == "unknown" for row in rows
            ),
            "up_observations": _boolean_observation_counts(rows, "up"),
            "running_observations": _boolean_observation_counts(rows, "running"),
            "link_local_ipv6_observations": _boolean_observation_counts(
                rows, "link_local_ipv6"
            ),
            "ipv4_present_observations": _boolean_observation_counts(
                rows, "ipv4_present"
            ),
            "service_browse": services,
        })

    return {
        "schema": "sanitized_mac_ncm_discovery_hint_summary_v1",
        "evidence_source": "existing_sanitized_mac_usb_snapshots_only",
        "capture_count": len(captures),
        "first_observed_at": captures[0]["observed_at"],
        "last_observed_at": captures[-1]["observed_at"],
        "attachment_windows": [capture["label"] for capture in captures],
        "helper_statuses": [capture["status"] for capture in captures],
        "configuration_count_observations": [capture["configuration_count"] for capture in captures],
        "active_configuration_observations": [capture["active_configuration"] for capture in captures],
        "descriptor_property_count_observations": [capture["descriptor_property_count"] for capture in captures],
        "binary_property_count_observations": [capture["binary_property_count"] for capture in captures],
        "interfaces": interfaces,
        "physical_device_continuity_proven": False,
        "sidecar_route_proven": False,
        "sidecar_admission_observed": False,
        "media_setup_observed": False,
        "frame_delivery_observed": False,
        "limit": (
            "Repeated DNS-SD Add observations are link-level discovery hints only. "
            "Partial browse output cannot prove a service connection, socket route, "
            "CDC Union edge, driver binding, cross-host physical identity, admission, "
            "media, frame delivery, or traffic attribution."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", action="append", required=True, metavar="JSON",
                        help="sanitized Mac USB snapshot; repeat for each window")
    parser.add_argument("--output", metavar="JSON",
                        help="optional output path; omit to write sanitized JSON to stdout")
    args = parser.parse_args()
    try:
        output = json.dumps(summarize([Path(value) for value in args.snapshot]),
                            sort_keys=True, separators=(",", ":")) + "\n"
        if args.output:
            with Path(args.output).open("x", encoding="utf-8") as stream:
                stream.write(output)
        else:
            sys.stdout.write(output)
    except Exception:
        print("Sanitized Mac NCM aggregation failed; input details were not emitted.",
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
