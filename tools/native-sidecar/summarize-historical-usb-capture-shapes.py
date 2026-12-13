#!/usr/bin/env python3
"""Summarize sanitized Mac and Windows USB captures without device identifiers.

This is a historical shape-counting aid only. It emits capture counts, fixed
status/configuration/interface-count distributions, and time ranges. It never
prints attachment labels, paths, PnP IDs, serials, descriptor bytes, addresses,
interface names, peers, or arbitrary input text. Aggregate host patterns do
not attest that captures belong to the same physical device.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
import glob
import json
from pathlib import Path
import re
import sys
from typing import Any


def _read(path: str) -> dict[str, Any] | None:
    try:
        with Path(path).open("r", encoding="utf-8-sig") as stream:
            value = json.load(stream)
        return value if isinstance(value, dict) else None
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None


def _value(value: Any) -> Any:
    if isinstance(value, dict):
        return value.get("value")
    return value


def _distribution(values: list[Any]) -> dict[str, int]:
    counts = Counter("unknown" if item is None else str(item) for item in values)
    return dict(sorted(counts.items()))


def _time_range(values: list[str | None]) -> dict[str, str | None]:
    parsed: list[tuple[datetime, str]] = []
    for value in values:
        if not isinstance(value, str):
            continue
        try:
            normalized = value.replace("Z", "+00:00")
            match = re.fullmatch(
                r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
                r"(?:\.(\d{1,7}))?([+-]\d{2}:\d{2})",
                normalized,
            )
            if match is None:
                continue
            fraction = match.group(2)
            if fraction is not None:
                normalized = (match.group(1) + "." +
                              fraction[:6].ljust(6, "0") + match.group(3))
            else:
                normalized = match.group(1) + match.group(3)
            parsed.append((datetime.fromisoformat(normalized), value))
        except ValueError:
            continue
    parsed.sort(key=lambda item: item[0])
    return {
        "first_observed_at": parsed[0][1] if parsed else None,
        "last_observed_at": parsed[-1][1] if parsed else None,
    }


def _mac_summary(paths: list[str]) -> dict[str, Any]:
    parsed: list[dict[str, Any]] = []
    failures = 0
    for path in paths:
        root = _read(path)
        result = root.get("sanitized_result") if root else None
        if not isinstance(result, dict):
            failures += 1
            continue
        capture = result.get("capture")
        capture = capture if isinstance(capture, dict) else {}
        interfaces = result.get("interfaces")
        links = result.get("ipad_ncm_network_links")
        parsed.append({
            "status": result.get("status") if result.get("status") in {
                "complete", "partial", "target_absent", "query_failed"
            } else "unknown",
            "target_count": capture.get("target_count")
            if type(capture.get("target_count")) is int else None,
            "active_configuration": _value(result.get("active_configuration")),
            "reported_configuration_count": _value(result.get("configuration_count")),
            "interface_rows": len(interfaces) if isinstance(interfaces, list) else None,
            "ncm_link_rows": len(links) if isinstance(links, list) else None,
            "observed_at": capture.get("observed_at")
            if isinstance(capture.get("observed_at"), str) else None,
        })
    present = [row for row in parsed if row["target_count"] == 1]
    return {
        "capture_file_count": len(paths),
        "parsed_capture_count": len(parsed),
        "unparsed_capture_count": failures,
        "status_distribution": _distribution([row["status"] for row in parsed]),
        "target_count_distribution": _distribution([row["target_count"] for row in parsed]),
        "time_range": _time_range([row["observed_at"] for row in parsed]),
        "target_present_capture_count": len(present),
        "target_present_active_configuration_distribution": _distribution(
            [row["active_configuration"] for row in present]),
        "target_present_reported_configuration_count_distribution": _distribution(
            [row["reported_configuration_count"] for row in present]),
        "target_present_interface_row_count_distribution": _distribution(
            [row["interface_rows"] for row in present]),
        "target_present_ncm_link_row_count_distribution": _distribution(
            [row["ncm_link_rows"] for row in present]),
    }


def _windows_summary(paths: list[str]) -> dict[str, Any]:
    parsed: list[dict[str, Any]] = []
    failures = 0
    for path in paths:
        root = _read(path)
        if not root:
            failures += 1
            continue
        capture = root.get("Capture")
        capture = capture if isinstance(capture, dict) else {}
        descriptor = root.get("DescriptorCapture")
        descriptor = descriptor if isinstance(descriptor, dict) else {}
        normalized = descriptor.get("Normalized")
        normalized = normalized if isinstance(normalized, dict) else {}
        tree = normalized.get("normalized_descriptor_tree")
        tree = tree if isinstance(tree, dict) else {}
        device = tree.get("device")
        device = device if isinstance(device, dict) else {}
        configurations = tree.get("configurations")
        configuration_values = []
        if isinstance(configurations, list):
            for configuration in configurations:
                if isinstance(configuration, dict):
                    value = _value(configuration.get("configuration_value"))
                    if type(value) is int:
                        configuration_values.append(value)
        preflight = root.get("ReadOnlyAggregatePreflight")
        preflight = preflight if isinstance(preflight, dict) else {}
        observed_at = capture.get("ObservedAt")
        if not isinstance(observed_at, str):
            observed_at = descriptor.get("FinishedAt")
        parsed.append({
            "status": normalized.get("status") if normalized.get("status") in {
                "complete", "partial"
            } else "unknown",
            "active_configuration": preflight.get("ActiveConfigurationValue"),
            "device_configuration_count": _value(device.get("configuration_count")),
            "configuration_values": sorted(set(configuration_values)),
            "ncm_descriptor_count": normalized.get("cdc_ncm_functional_descriptor_count"),
            "union_descriptor_count": normalized.get("cdc_union_descriptor_count"),
            "union_relation_count": normalized.get("cdc_union_slave_relation_count"),
            "observed_at": observed_at if isinstance(observed_at, str) else None,
        })
    complete = [row for row in parsed if row["status"] == "complete"]
    configuration_sets = [
        ",".join(str(value) for value in row["configuration_values"])
        if row["configuration_values"] else None
        for row in complete
    ]
    return {
        "capture_file_count": len(paths),
        "parsed_capture_count": len(parsed),
        "unparsed_capture_count": failures,
        "status_distribution": _distribution([row["status"] for row in parsed]),
        "time_range": _time_range([row["observed_at"] for row in parsed]),
        "complete_capture_count": len(complete),
        "complete_active_configuration_distribution": _distribution(
            [row["active_configuration"] for row in complete]),
        "complete_device_configuration_count_distribution": _distribution(
            [row["device_configuration_count"] for row in complete]),
        "complete_configuration_value_set_distribution": _distribution(configuration_sets),
        "complete_ncm_descriptor_count_distribution": _distribution(
            [row["ncm_descriptor_count"] for row in complete]),
        "complete_union_descriptor_count_distribution": _distribution(
            [row["union_descriptor_count"] for row in complete]),
        "complete_union_relation_count_distribution": _distribution(
            [row["union_relation_count"] for row in complete]),
    }


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    mac_paths = sorted(glob.glob(str(root / "artifacts/macos-lab/mac-usb-mac-window-*.json")))
    windows_paths = sorted(glob.glob(str(root / "artifacts/usb-debug/descriptor-pnp-join-*.json")))
    report = {
        "schema": "historical_usb_capture_shape_summary_v1",
        "identity_verification": "not_performed",
        "physical_device_continuity": "not_attested",
        "mac": _mac_summary(mac_paths),
        "windows": _windows_summary(windows_paths),
    }
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
