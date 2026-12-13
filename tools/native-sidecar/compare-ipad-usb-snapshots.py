#!/usr/bin/env python3
"""Compare sanitized Mac IORegistry/descriptor and Windows USB descriptor/PnP snapshots.

This emits host-local shape candidates only. It never establishes physical
device continuity, Mac descriptor membership, Sidecar route, or admission.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import json
import re
import sys
from pathlib import Path
from typing import Any


MAC_LABEL = re.compile(r"mac-window-(?:0[1-9]|[1-9][0-9]{1,2})\Z")
WINDOWS_LABEL = re.compile(r"windows-window-(?:0[1-9]|[1-9][0-9])\Z")
ISO_TIMESTAMP = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
    r"(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})\Z"
)


def _enum(value: Any, allowed: set[str]) -> str | None:
    return value if isinstance(value, str) and value in allowed else None


def _container_candidate_summary(candidates: Any) -> dict[str, int] | None:
    """Project only sanitized ContainerId comparison counts for PnP candidates."""
    if not isinstance(candidates, list):
        return None
    matches = 0
    mismatches = 0
    verified_present_direct_children = 0
    for candidate in candidates:
        if not isinstance(candidate, dict):
            continue
        if (candidate.get("PnpPresent") is not True or
                candidate.get("ParentMatchesSelectedTarget") is not True):
            continue
        verified_present_direct_children += 1
        comparison = candidate.get("ContainerIdMatchesSelectedTarget")
        if comparison is True:
            matches += 1
        elif comparison is False:
            mismatches += 1
    return {
        "listed_child_candidate_count": len(candidates),
        "present_direct_child_candidate_count": verified_present_direct_children,
        "container_id_match_count": matches,
        "container_id_mismatch_count": mismatches,
        "container_id_unknown_count": len(candidates) - matches - mismatches,
    }


def _parse_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not ISO_TIMESTAMP.fullmatch(value):
        return None
    normalized = value.replace("Z", "+00:00")
    # Windows DateTimeOffset can emit seven fractional digits (100 ns ticks),
    # while Python 3.10 datetime accepts at most six (microseconds). Keep the
    # original string for provenance and truncate only during datetime parse;
    # comparison deltas are reported to microsecond precision below.
    match = re.fullmatch(
        r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
        r"(?:\.(\d{1,7}))?([+-]\d{2}:\d{2})",
        normalized,
    )
    if match is None:
        return None
    fraction = match.group(2)
    if fraction is not None:
        normalized = match.group(1) + "." + fraction[:6].ljust(6, "0") + match.group(3)
    else:
        normalized = match.group(1) + match.group(3)
    try:
        return datetime.fromisoformat(normalized)
    except ValueError:
        return None


def _timestamp(value: Any) -> str | None:
    return value if _parse_datetime(value) is not None else None


def _cross_capture_relationship(
    value: dict[str, Any] | None, mac_label: str, windows_label: str | None,
) -> dict[str, Any]:
    """Project a label-bound operator statement without upgrading identity proof."""
    if value is None:
        relationship: dict[str, Any] = {
            "from_attachment_window": mac_label,
            "to_attachment_window": windows_label,
            "physical_device_continuity": "not_attested",
            "attested_at": None,
            "attestation_source": "unknown",
            "identity_verification": "not_performed",
        }
    else:
        if set(value) != {"cross_capture_relationship"}:
            raise ValueError
        raw = value.get("cross_capture_relationship")
        required = {
            "from_attachment_window", "to_attachment_window",
            "physical_device_continuity", "attested_at",
            "attestation_source", "identity_verification",
        }
        if not isinstance(raw, dict) or set(raw) != required:
            raise ValueError
        if (raw.get("from_attachment_window") != mac_label or
                raw.get("to_attachment_window") != windows_label or
                raw.get("identity_verification") != "not_performed"):
            raise ValueError
        continuity = raw.get("physical_device_continuity")
        attested_at = raw.get("attested_at")
        source = raw.get("attestation_source")
        if continuity == "user_reported":
            if _timestamp(attested_at) is None or source != "user_report":
                raise ValueError
        elif continuity == "not_attested":
            if attested_at is not None or source != "unknown":
                raise ValueError
        else:
            raise ValueError
        relationship = {
            "from_attachment_window": mac_label,
            "to_attachment_window": windows_label,
            "physical_device_continuity": continuity,
            "attested_at": attested_at,
            "attestation_source": source,
            "identity_verification": "not_performed",
        }
    return {
        **relationship,
        "physical_device_continuity_cryptographically_proven": False,
    }


def _record_coverage_state(
    *, list_present: bool, records_seen: int | None, records_rejected: int | None,
    target_absent: bool = False,
) -> str:
    if target_absent:
        return "target_absent"
    if not list_present:
        return "unavailable"
    if records_rejected is None or records_rejected > 0:
        return "partial"
    if records_seen == 0:
        return "no_records"
    return "complete"


def _windows_capture_metadata(snapshot: dict[str, Any]) -> dict[str, Any]:
    capture = snapshot.get("Capture")
    if isinstance(capture, dict):
        preflight = snapshot.get("ReadOnlyAggregatePreflight")
        descriptor = snapshot.get("DescriptorCapture")
        normalized = descriptor.get("Normalized") if isinstance(descriptor, dict) else None
        target_count = capture.get("TargetCount")
        preflight_target_count = preflight.get("TargetCount") if isinstance(preflight, dict) else None
        descriptor_exit = descriptor.get("ExitCode") if isinstance(descriptor, dict) else None
        if (
            not isinstance(preflight, dict)
            or preflight.get("PnpInventoryComplete") is not True
            or preflight.get("ActiveProtocolRequestsSent") is not False
            or isinstance(preflight_target_count, bool)
            or type(preflight_target_count) is not int
            or preflight_target_count != 1
            or isinstance(target_count, bool)
            or type(target_count) is not int
            or target_count != 1
            or capture.get("Status") != "complete"
            or capture.get("TargetCountSource") != "windows_pnp"
            or not isinstance(descriptor, dict)
            or descriptor.get("Source") != "windows_standard_get_descriptor"
            or isinstance(descriptor_exit, bool)
            or type(descriptor_exit) is not int
            or descriptor_exit != 0
            or descriptor.get("StandardGetDescriptorControlRequestsSent") is not True
            or descriptor.get("StringDescriptorsRequested") is not False
            or descriptor.get("AppleVendorOrClassRequestsSent") is not False
            or descriptor.get("ConfigurationSelectionRequestsSent") is not False
            or descriptor.get("NcmNegotiationRequestsSent") is not False
            or not isinstance(normalized, dict)
            or normalized.get("status") != "complete"
        ):
            raise ValueError
        return {
            "schema_generation": "capture_envelope_v1",
            "attachment_window": capture.get("AttachmentWindow"),
            "observed_at": capture.get("ObservedAt"),
            "status": capture.get("Status"),
            "target_count": capture.get("TargetCount"),
            "target_count_source": capture.get("TargetCountSource"),
        }

    # Earlier sanitized v1 reports predate the Capture envelope and attachment
    # labels. Accept only the known read-only preflight + normalized standard
    # descriptor shape, and expose them as unlabelled legacy captures.
    preflight = snapshot.get("ReadOnlyAggregatePreflight")
    descriptor = snapshot.get("DescriptorCapture")
    normalized = descriptor.get("Normalized") if isinstance(descriptor, dict) else None
    protocol_requests_sent = None
    if isinstance(preflight, dict):
        if "ActiveProtocolRequestsSent" in preflight:
            protocol_requests_sent = preflight.get("ActiveProtocolRequestsSent")
        else:
            protocol_requests_sent = preflight.get("ProtocolRequestsSent")
    observed_at = _timestamp(snapshot.get("CaptureStartedAt"))
    if observed_at is None and isinstance(preflight, dict):
        observed_at = _timestamp(preflight.get("StartedAt"))
    if observed_at is None and isinstance(descriptor, dict):
        observed_at = _timestamp(descriptor.get("StartedAt"))
    target_count = preflight.get("TargetCount") if isinstance(preflight, dict) else None
    descriptor_exit = descriptor.get("ExitCode") if isinstance(descriptor, dict) else None
    if (
        snapshot.get("Version") != 1
        or not isinstance(preflight, dict)
        or preflight.get("PnpInventoryComplete") is not True
        or isinstance(target_count, bool)
        or type(target_count) is not int
        or target_count != 1
        or protocol_requests_sent is not False
        or not isinstance(descriptor, dict)
        or descriptor.get("Source") != "windows_standard_get_descriptor"
        or isinstance(descriptor_exit, bool)
        or type(descriptor_exit) is not int
        or descriptor_exit != 0
        or not isinstance(normalized, dict)
        or normalized.get("status") != "complete"
        or observed_at is None
    ):
        raise ValueError
    return {
        "schema_generation": "legacy_v1_unlabelled",
        "attachment_window": None,
        "observed_at": observed_at,
        "status": "legacy_v1_unlabelled",
        "target_count": target_count,
        "target_count_source": "legacy_windows_pnp_preflight",
    }


def _read_object(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8-sig") as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise ValueError
    return value


def _field(value: Any) -> Any:
    if isinstance(value, dict) and "value" in value:
        return value.get("value")
    return value


def _int(value: Any, maximum: int = 255, minimum: int = 0) -> int | None:
    value = _field(value)
    if (isinstance(value, bool) or not isinstance(value, int) or
            not minimum <= value <= maximum):
        return None
    return value


def _int_list(value: Any, maximum_count: int = 255) -> list[int] | None:
    if not isinstance(value, list) or len(value) > maximum_count:
        return None
    projected = [_int(item) for item in value]
    if any(item is None for item in projected) or len(set(projected)) != len(projected):
        return None
    return sorted(int(item) for item in projected)


def _mac_shape(item: dict[str, Any]) -> dict[str, Any] | None:
    number = _int(item.get("interface"))
    alt = _int(item.get("alternate_setting"))
    endpoints = _int(item.get("endpoint_count"))
    config = _int(item.get("configuration_value"), minimum=1)
    klass = item.get("class")
    if not isinstance(klass, str) or not re.fullmatch(r"[0-9a-fA-F]{2}/[0-9a-fA-F]{2}/[0-9a-fA-F]{2}", klass):
        klass = None
    if None in (number, alt, endpoints, config) or klass is None:
        return None
    return {
        "interface": number,
        "class_subclass_protocol": klass.upper(),
        "alternate_setting": alt,
        "endpoint_count": endpoints,
        "reported_configuration_value": config,
    }


def _mac_descriptor_inventory(mac: dict[str, Any]) -> dict[str, Any] | None:
    inventory = mac.get("descriptor_property_inventory")
    if not isinstance(inventory, dict):
        return None
    result: dict[str, Any] = {}
    categories = ("device", "interface", "ncm_data", "ethernet_interface", "other")
    for scope in ("io_usb_plane", "io_service_device_tree"):
        source = inventory.get(scope)
        if not isinstance(source, dict):
            continue
        safe_scope: dict[str, Any] = {}
        for name in ("node_count", "descriptor_named_property_count", "binary_property_count"):
            safe_scope[name] = _int(source.get(name), 65536)
        for field in ("node_scope_counts", "descriptor_named_property_counts_by_scope",
                      "binary_property_counts_by_scope"):
            counts = source.get(field)
            safe_scope[field] = {
                category: _int(counts.get(category), 65536)
                for category in categories
            } if isinstance(counts, dict) else None
        lengths = source.get("binary_property_lengths")
        safe_scope["binary_property_lengths"] = (
            [_int(value, 65536) for value in lengths[:256]]
            if isinstance(lengths, list) else None
        )
        result[scope] = safe_scope
    return result or None


def _windows_shapes(snapshot: dict[str, Any]) -> tuple[int | None, list[dict[str, Any]], dict[str, Any], list[int], list[dict[str, Any]]]:
    preflight = snapshot.get("ReadOnlyAggregatePreflight")
    descriptor = snapshot.get("DescriptorCapture")
    if not isinstance(preflight, dict) or not isinstance(descriptor, dict):
        raise ValueError
    active = _int(preflight.get("ActiveConfigurationValue"), minimum=1)
    normalized = descriptor.get("Normalized")
    tree = normalized.get("normalized_descriptor_tree") if isinstance(normalized, dict) else None
    configs = tree.get("configurations") if isinstance(tree, dict) else None
    if not isinstance(configs, list):
        raise ValueError
    device = tree.get("device") if isinstance(tree, dict) else None
    normalized_count = _int(normalized.get("configuration_count"), minimum=1)
    device_count = (
        _int(device.get("configuration_count"), minimum=1)
        if isinstance(device, dict) else None
    )
    if (normalized_count != len(configs) or device_count != len(configs)):
        raise ValueError

    shapes: list[dict[str, Any]] = []
    configuration_summaries: list[dict[str, Any]] = []
    configuration_values: set[int] = set()
    interface_alt_pairs: set[tuple[int, int, int]] = set()
    tree_interface_count = 0
    tree_interface_descriptor_count = 0
    tree_expected_endpoint_count = 0
    tree_endpoint_count = 0
    tree_configuration_interface_declaration_count = 0
    tree_interface_class_counts: dict[str, int] = {}
    tree_class_specific_descriptor_count = 0
    tree_recognized_class_specific_descriptor_count = 0
    tree_unknown_class_specific_descriptor_count = 0
    tree_class_specific_subtype_counts: dict[str, int] = {}
    tree_cdc_ncm_count = 0
    tree_cdc_union_count = 0
    tree_cdc_union_slave_count = 0
    tree_cdc_union_slave_distribution: dict[str, int] = {}
    tree_iad_count = 0
    tree_iad_interfaces_covered_count = 0
    tree_iad_range_length_distribution: dict[str, int] = {}
    configuration_records_rejected = 0
    interface_records_seen = 0
    interface_records_rejected = 0
    for config_position, config in enumerate(configs):
        if not isinstance(config, dict):
            configuration_records_rejected += 1
            continue
        config_value = _int(config.get("configuration_value"), minimum=1)
        interfaces = config.get("interfaces")
        if (config_value is None or not isinstance(interfaces, list) or
                config_value in configuration_values):
            configuration_records_rejected += 1
            if isinstance(interfaces, list):
                interface_records_seen += len(interfaces)
                interface_records_rejected += len(interfaces)
            continue
        configuration_values.add(config_value)
        descriptor_index_record = config.get("descriptor_index")
        descriptor_index = _int(
            descriptor_index_record.get("value")
            if isinstance(descriptor_index_record, dict) else config_position,
            maximum=15, minimum=0,
        )
        if descriptor_index is None or descriptor_index != config_position:
            raise ValueError
        declared_interface_count = _int(
            config.get("declared_interface_count"), maximum=255, minimum=0
        )
        config_interface_numbers: set[int] = set()
        config_interface_class_counts: dict[str, int] = {}
        config_class_specific_subtype_counts: dict[str, int] = {}
        config_endpoint_count = 0
        config_ncm_count = 0
        config_union_count = 0
        config_ethernet_count = 0
        for item in interfaces:
            interface_records_seen += 1
            if not isinstance(item, dict):
                interface_records_rejected += 1
                raise ValueError
            number = _int(item.get("interface_number"))
            alt = _int(item.get("alternate_setting"))
            endpoint_count = _int(item.get("endpoint_count"))
            class_code = _int(item.get("class_code"))
            subclass = _int(item.get("subclass_code"))
            protocol = _int(item.get("protocol_code"))
            if None in (number, alt, endpoint_count, class_code, subclass, protocol):
                interface_records_rejected += 1
                raise ValueError
            pair = (config_value, number, alt)
            if pair in interface_alt_pairs:
                raise ValueError
            interface_alt_pairs.add(pair)
            endpoint_records = item.get("endpoints")
            if (not isinstance(endpoint_records, list) or
                    len(endpoint_records) != endpoint_count or
                    any(not isinstance(endpoint, dict) for endpoint in endpoint_records)):
                raise ValueError
            config_interface_numbers.add(number)
            tree_expected_endpoint_count += endpoint_count
            tree_endpoint_count += len(endpoint_records)
            config_endpoint_count += len(endpoint_records)
            class_key = f"{class_code:02X}/{subclass:02X}/{protocol:02X}"
            config_interface_class_counts[class_key] = (
                config_interface_class_counts.get(class_key, 0) + 1
            )
            shapes.append({
                "configuration_value": config_value,
                "interface": number,
                "class_subclass_protocol": f"{class_code:02X}/{subclass:02X}/{protocol:02X}",
                "alternate_setting": alt,
                "endpoint_count": endpoint_count,
            })
        if declared_interface_count is None or declared_interface_count != len(config_interface_numbers):
            raise ValueError
        tree_configuration_interface_declaration_count += declared_interface_count
        tree_interface_count += len(config_interface_numbers)
        tree_interface_descriptor_count += len(interfaces)
        for class_key, count in config_interface_class_counts.items():
            tree_interface_class_counts[class_key] = (
                tree_interface_class_counts.get(class_key, 0) + count
            )

        class_specific = config.get("class_specific_descriptors")
        iad_ranges = config.get("iad_ranges")
        if not isinstance(class_specific, list) or not isinstance(iad_ranges, list):
            raise ValueError
        for descriptor in class_specific:
            if not isinstance(descriptor, dict):
                raise ValueError
            subtype = _int(descriptor.get("subtype"))
            kind = descriptor.get("kind")
            if subtype is None or not isinstance(kind, str):
                raise ValueError
            tree_class_specific_descriptor_count += 1
            subtype_key = f"{subtype:02X}"
            tree_class_specific_subtype_counts[subtype_key] = (
                tree_class_specific_subtype_counts.get(subtype_key, 0) + 1
            )
            config_class_specific_subtype_counts[subtype_key] = (
                config_class_specific_subtype_counts.get(subtype_key, 0) + 1
            )
            if kind == "unknown_cs_interface":
                tree_unknown_class_specific_descriptor_count += 1
            else:
                tree_recognized_class_specific_descriptor_count += 1
            if kind == "cdc_ncm":
                tree_cdc_ncm_count += 1
                config_ncm_count += 1
            elif kind == "cdc_union":
                slaves = descriptor.get("slave_interfaces")
                if not isinstance(slaves, list) or not slaves:
                    raise ValueError
                slave_numbers = [_int(slave) for slave in slaves]
                if (any(number is None for number in slave_numbers) or
                        len(set(slave_numbers)) != len(slave_numbers)):
                    raise ValueError
                tree_cdc_union_count += 1
                tree_cdc_union_slave_count += len(slaves)
                slave_count_key = str(len(slaves))
                tree_cdc_union_slave_distribution[slave_count_key] = (
                    tree_cdc_union_slave_distribution.get(slave_count_key, 0) + 1
                )
                config_union_count += 1
            elif kind == "cdc_ethernet":
                config_ethernet_count += 1

        for iad in iad_ranges:
            if not isinstance(iad, dict):
                raise ValueError
            iad_interface_count = _int(iad.get("interface_count"), minimum=1)
            if iad_interface_count is None:
                raise ValueError
            tree_iad_count += 1
            tree_iad_interfaces_covered_count += iad_interface_count
            iad_length_key = str(iad_interface_count)
            tree_iad_range_length_distribution[iad_length_key] = (
                tree_iad_range_length_distribution.get(iad_length_key, 0) + 1
            )

        total_length_record = config.get("total_length_bytes")
        total_length = _int(
            total_length_record.get("value")
            if isinstance(total_length_record, dict) else None,
            maximum=32768, minimum=9,
        )
        if total_length is None or descriptor_index is None:
            raise ValueError
        configuration_summaries.append({
            "descriptor_index": descriptor_index,
            "configuration_value": config_value,
            "total_length_bytes": total_length,
            "declared_interface_count": declared_interface_count,
            "distinct_interface_count": len(config_interface_numbers),
            "interface_descriptor_count": len(interfaces),
            "endpoint_descriptor_count": config_endpoint_count,
            "interface_class_tuple_counts": config_interface_class_counts,
            "class_specific_interface_descriptor_count": len(class_specific),
            "class_specific_interface_subtype_counts": config_class_specific_subtype_counts,
            "union_descriptor_count": config_union_count,
            "ncm_functional_descriptor_count": config_ncm_count,
            "ethernet_functional_descriptor_count": config_ethernet_count,
            "iad_descriptor_count": len(iad_ranges),
        })

    aggregate_counts = {
        "configuration_interface_declaration_count": tree_configuration_interface_declaration_count,
        "interface_count": tree_interface_count,
        "interface_descriptor_count": tree_interface_descriptor_count,
        "alternate_setting_count": tree_interface_descriptor_count,
        "endpoint_descriptor_count_expected": tree_expected_endpoint_count,
        "endpoint_descriptor_count": tree_endpoint_count,
        "cdc_ncm_functional_descriptor_count": tree_cdc_ncm_count,
        "cdc_union_descriptor_count": tree_cdc_union_count,
        "cdc_union_slave_relation_count": tree_cdc_union_slave_count,
        "class_specific_interface_descriptor_count": tree_class_specific_descriptor_count,
        "recognized_class_specific_interface_descriptor_count": tree_recognized_class_specific_descriptor_count,
        "unknown_class_specific_interface_descriptor_count": tree_unknown_class_specific_descriptor_count,
        "iad_descriptor_count": tree_iad_count,
        "iad_interfaces_covered_count": tree_iad_interfaces_covered_count,
    }
    for field, expected in aggregate_counts.items():
        reported = _int(normalized.get(field), maximum=65535, minimum=0)
        if reported is None or reported != expected:
            raise ValueError
    distribution_counts = {
        "interface_class_subclass_protocol_counts": tree_interface_class_counts,
        "class_specific_interface_subtype_counts": tree_class_specific_subtype_counts,
        "cdc_union_slave_count_distribution": tree_cdc_union_slave_distribution,
        "iad_interface_range_length_distribution": tree_iad_range_length_distribution,
    }
    for field, expected in distribution_counts.items():
        reported = normalized.get(field)
        if not isinstance(reported, dict):
            raise ValueError
        projected: dict[str, int] = {}
        for key, value in reported.items():
            if not isinstance(key, str):
                raise ValueError
            count = _int(value, maximum=65535, minimum=0)
            if count is None:
                raise ValueError
            projected[key] = count
        if projected != expected:
            raise ValueError
    coverage = {
        "configuration_records_seen": len(configs),
        "configuration_values_accepted": sorted(configuration_values),
        "configuration_records_rejected": configuration_records_rejected,
        "interface_records_seen": interface_records_seen,
        "interface_shape_records_accepted": len(shapes),
        "interface_records_rejected": interface_records_rejected,
        "coverage_state": _record_coverage_state(
            list_present=True,
            records_seen=interface_records_seen,
            records_rejected=interface_records_rejected + configuration_records_rejected,
        ),
        "all_provided_records_projected": (
            interface_records_seen > 0 and len(configs) > 0 and
            configuration_records_rejected == 0 and interface_records_rejected == 0
        ),
    }
    return active, shapes, coverage, sorted(configuration_values), configuration_summaries


def _mac_descriptor_envelope(
    value: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Validate and project the bounded Mac descriptor wrapper schema."""
    capture = value.get("capture")
    summary = value.get("descriptor_summary")
    if not isinstance(capture, dict) or not isinstance(summary, dict):
        return None
    capture_keys = {
        "schema_generation", "host_os", "attachment_window", "observed_at",
        "status", "target_count", "target_count_source",
        "device_request_method_called", "descriptor_bus_reads_possible",
        "usb_device_open_called", "sidecar_inactive_confirmed_by_operator",
        "active_configuration_value_observed",
        "io_usb_host_exclusive_ownership_attempted",
        "io_usb_host_exclusive_ownership_established",
    }
    if (set(capture) != capture_keys or
            capture.get("schema_generation") != "mac_usb_standard_descriptor_summary_v2" or
            capture.get("host_os") != "macos" or
            capture.get("target_count_source") !=
                "IOUSBHostDevice.createMatchingDictionaryWithVendorID_productID" or
            capture.get("descriptor_bus_reads_possible") is not True or
            capture.get("device_request_method_called") is not False or
            capture.get("usb_device_open_called") is not False or
            capture.get("sidecar_inactive_confirmed_by_operator") is not True):
        raise ValueError
    status = _enum(capture.get("status"), {
        "complete", "partial", "target_absent", "target_not_unique",
        "matching_unavailable", "matching_failed", "device_interface_unavailable",
        "configuration_metadata_unavailable",
    })
    if status is None or summary.get("status") != status:
        raise ValueError
    target_count = _int(capture.get("target_count"), 4096)
    if (target_count is None and status not in {"matching_unavailable", "matching_failed"}) or (
            target_count == 0 and status != "target_absent") or (
            target_count is not None and target_count > 1 and status != "target_not_unique") or (
            status in {"complete", "partial", "device_interface_unavailable", "configuration_metadata_unavailable"}
            and target_count != 1) or (status == "target_absent" and target_count != 0) or (
            status == "target_not_unique" and (target_count is None or target_count < 2)):
        raise ValueError
    attempted = capture.get("io_usb_host_exclusive_ownership_attempted")
    established = capture.get("io_usb_host_exclusive_ownership_established")
    if not isinstance(attempted, bool) or not isinstance(established, bool):
        raise ValueError
    if established and not attempted:
        raise ValueError
    if status in {"complete", "partial"}:
        if target_count != 1 or not attempted or not established:
            raise ValueError
        if (summary.get("schema") != "mac_usb_descriptor_summary_v2" or
                summary.get("target_count") != 1 or
                summary.get("usb_device_open_called") is not False or
                summary.get("device_request_method_called") is not False or
                summary.get("descriptor_bus_reads_possible") is not True or
                summary.get("configuration_selection_sent") is not False or
                summary.get("device_reset_sent") is not False or
                summary.get("string_descriptors_requested") is not False):
            raise ValueError
        config_count = _int(summary.get("configuration_count"), 16, 1)
        active_value = _int(summary.get("active_configuration_value"), 255)
        active_observed = summary.get("active_configuration_value_observed")
        complete = summary.get("configurations_complete")
        configs = summary.get("configurations")
        if (config_count is None or active_value is None or
                not isinstance(active_observed, bool) or not isinstance(complete, bool) or
                not isinstance(configs, list) or len(configs) > config_count or
                (status == "complete" and (len(configs) != config_count or not complete)) or
                (status == "partial" and (len(configs) >= config_count or complete))):
            raise ValueError
        if capture.get("active_configuration_value_observed") is not active_observed:
            raise ValueError
        observed_at = _timestamp(capture.get("observed_at"))
        if observed_at is None:
            raise ValueError
        shapes: list[dict[str, Any]] = []
        configuration_values: set[int] = set()
        interface_alt_pairs: set[tuple[int, int, int]] = set()
        ncm_count = 0
        ethernet_count = 0
        union_count = 0
        union_slave_count = 0
        config_rows: list[dict[str, Any]] = []
        for config in configs:
            if not isinstance(config, dict):
                raise ValueError
            config_value = _int(config.get("value"), 255, 1)
            declared_interfaces = _int(config.get("declared_interface_count"), 255)
            interfaces = config.get("interfaces")
            if (config_value is None or config_value in configuration_values or
                    declared_interfaces is None or not isinstance(interfaces, list) or
                    len(interfaces) > 256):
                raise ValueError
            configuration_values.add(config_value)
            config_interface_numbers: set[int] = set()
            union_edges: list[dict[str, Any]] = []
            interface_evidence: list[dict[str, Any]] = []
            for interface in interfaces:
                if not isinstance(interface, dict):
                    raise ValueError
                number = _int(interface.get("number"))
                alternate = _int(interface.get("alternate"))
                klass = _int(interface.get("class"))
                subclass = _int(interface.get("subclass"))
                protocol = _int(interface.get("protocol"))
                endpoint_count = _int(interface.get("declared_endpoint_count"))
                endpoints = interface.get("endpoints")
                if (None in (number, alternate, klass, subclass, protocol, endpoint_count) or
                        not isinstance(endpoints, list) or len(endpoints) != endpoint_count or
                        (config_value, number, alternate) in interface_alt_pairs):
                    raise ValueError
                interface_alt_pairs.add((config_value, number, alternate))
                config_interface_numbers.add(number)
                shape = {
                    "configuration_value": config_value,
                    "interface": number,
                    "class_subclass_protocol": f"{klass:02X}/{subclass:02X}/{protocol:02X}",
                    "alternate_setting": alternate,
                    "endpoint_count": endpoint_count,
                    "reported_configuration_value": config_value,
                }
                shapes.append(shape)
                union = interface.get("cdc_union")
                if union is not None:
                    if not isinstance(union, dict) or set(union) != {"master", "slaves"}:
                        raise ValueError
                    master = _int(union.get("master"))
                    slaves = _int_list(union.get("slaves"), 16)
                    if master is None or slaves is None or not slaves:
                        raise ValueError
                    union_count += 1
                    union_slave_count += len(slaves)
                    union_edges.append({
                        "control_interface": number,
                        "declared_union_master": master,
                        "slave_interfaces": slaves,
                        "master_matches_containing_interface": master == number,
                    })
                ncm = _int(interface.get("ncm_functional_descriptor_count"), 255)
                ncm_version = _int(interface.get("ncm_version_bcd"), 65535)
                ncm_capabilities = _int(interface.get("ncm_capabilities"), 255)
                ethernet = _int(interface.get("ethernet_functional_descriptor_count"), 255)
                ethernet_statistics = _int(
                    interface.get("ethernet_statistics_capabilities"), 0xFFFFFFFF)
                ethernet_max_segment = _int(interface.get("ethernet_max_segment_size"), 65535)
                ethernet_multicast = _int(interface.get("ethernet_multicast_filter_count"), 65535)
                ethernet_power = _int(interface.get("ethernet_power_filter_count"), 255)
                if None in (ncm, ncm_version, ncm_capabilities, ethernet,
                            ethernet_statistics, ethernet_max_segment,
                            ethernet_multicast, ethernet_power):
                    raise ValueError
                ncm_count += ncm
                ethernet_count += ethernet
                interface_evidence.append({
                    "number": number, "class": klass, "subclass": subclass,
                    "protocol": protocol, "ncm_functional_descriptor_count": ncm,
                    "ncm_version_bcd": ncm_version,
                    "ncm_capabilities": ncm_capabilities,
                    "ethernet_functional_descriptor_count": ethernet,
                    "ethernet_statistics_capabilities": ethernet_statistics,
                    "ethernet_max_segment_size": ethernet_max_segment,
                    "ethernet_multicast_filter_count": ethernet_multicast,
                    "ethernet_power_filter_count": ethernet_power,
                })
            if len(config_interface_numbers) != declared_interfaces:
                raise ValueError
            config_ncm = _int(config.get("cdc_ncm_functional_descriptor_count"), 256)
            config_ethernet = _int(config.get("cdc_ethernet_functional_descriptor_count"), 256)
            config_union = _int(config.get("cdc_union_descriptor_count"), 256)
            union_master_mismatch = _int(config.get("union_master_mismatch_count"), 256)
            union_missing_slave = _int(config.get("union_missing_slave_count"), 4096)
            ncm_location_mismatch = _int(config.get("ncm_descriptor_location_mismatch_count"), 256)
            if (config_ncm is None or config_ethernet is None or config_union is None or
                    union_master_mismatch is None or union_missing_slave is None or
                    ncm_location_mismatch is None):
                raise ValueError
            for edge in union_edges:
                master = edge["declared_union_master"]
                slaves = edge["slave_interfaces"]
                master_rows = [item for item in interface_evidence if item["number"] == master]
                slave_rows = {
                    slave: [item for item in interface_evidence if item["number"] == slave]
                    for slave in slaves
                }
                master_present = bool(master_rows)
                master_is_ncm_control = any(
                    item["class"] == 0x02 and item["subclass"] == 0x0D
                    for item in master_rows
                )
                ncm_descriptor_on_master = any(
                    item["ncm_functional_descriptor_count"] > 0
                    for item in master_rows
                )
                ncm_metadata = next((item for item in master_rows
                                     if item["ncm_functional_descriptor_count"] == 1), None)
                ethernet_metadata = next((item for item in master_rows
                                          if item["ethernet_functional_descriptor_count"] == 1), None)
                ncm_version = ncm_metadata["ncm_version_bcd"] if ncm_metadata else None
                ethernet_max_segment = (
                    ethernet_metadata["ethernet_max_segment_size"]
                    if ethernet_metadata else None
                )
                slaves_present = all(slave_rows[slave] for slave in slaves)
                slaves_have_cdc_data_class = all(
                    any(item["class"] == 0x0A and item["subclass"] == 0x00
                        for item in slave_rows[slave])
                    for slave in slaves
                )
                edge["master_interface_present"] = master_present
                edge["master_is_cdc_ncm_control_class"] = master_is_ncm_control
                edge["ncm_functional_descriptor_on_master"] = ncm_descriptor_on_master
                edge["ncm_version_bcd"] = ncm_version
                edge["ethernet_functional_descriptor_on_master"] = ethernet_metadata is not None
                edge["ethernet_max_segment_size"] = ethernet_max_segment
                edge["windows_ncm_metadata_compatible"] = bool(
                    ncm_version == 0x0100 and ethernet_max_segment is not None and
                    ethernet_max_segment >= 1514
                )
                edge["slave_interfaces_present"] = slaves_present
                edge["slaves_have_cdc_data_class"] = slaves_have_cdc_data_class
                edge["slave_interface_class_shapes"] = [
                    {
                        "interface": slave,
                        "class_subclass_protocol": sorted({
                            f"{item['class']:02X}/{item['subclass']:02X}/{item['protocol']:02X}"
                            for item in slave_rows[slave]
                        }),
                    }
                    for slave in slaves
                ]
                edge["configuration_union_master_mismatch_count"] = union_master_mismatch
                edge["configuration_union_missing_slave_count"] = union_missing_slave
                edge["configuration_ncm_location_mismatch_count"] = ncm_location_mismatch
                edge["ncm_union_relation_validated"] = bool(
                    edge["master_matches_containing_interface"] and master_present and
                    master_is_ncm_control and ncm_descriptor_on_master and slaves_present and
                    slaves_have_cdc_data_class and
                    union_master_mismatch == 0 and union_missing_slave == 0 and
                    ncm_location_mismatch == 0
                )
            config_rows.append({
                "configuration_value": config_value,
                "interface_descriptor_count": len(interfaces),
                "cdc_ncm_functional_descriptor_count": config_ncm,
                "cdc_ethernet_functional_descriptor_count": config_ethernet,
                "cdc_union_descriptor_count": config_union,
                "union_master_mismatch_count": union_master_mismatch,
                "union_missing_slave_count": union_missing_slave,
                "ncm_descriptor_location_mismatch_count": ncm_location_mismatch,
                "cdc_union_edges": union_edges,
            })
        if ncm_count != sum(row["cdc_ncm_functional_descriptor_count"] for row in config_rows):
            raise ValueError
        if ethernet_count != sum(row["cdc_ethernet_functional_descriptor_count"] for row in config_rows):
            raise ValueError
        if union_count != sum(row["cdc_union_descriptor_count"] for row in config_rows):
            raise ValueError
        adapted = {
            "status": status,
            "capture": {
                "status": status,
                "target_count": target_count,
                "target_count_source": "macos_io_usb_host_descriptor_api",
                "attachment_window": capture.get("attachment_window"),
                "host_os": "macos",
                "observed_at": observed_at,
            },
            "configuration_count": config_count,
            "active_configuration": active_value if active_observed else None,
            "interfaces": [
                {"interface": item["interface"],
                 "alternate_setting": item["alternate_setting"],
                 "endpoint_count": item["endpoint_count"],
                 "configuration_value": item["configuration_value"],
                 "class": item["class_subclass_protocol"]}
                for item in shapes
            ],
            "ipad_ncm_network_links": None,
            # Descriptor-tree rows are configuration members, not a claim that
            # every advertised configuration is the currently active tree.
            "interface_configuration_membership": "unknown",
        }
        evidence = {
            "source": "bounded_mac_standard_configuration_descriptors",
            "descriptor_membership": (
                "observed_within_each_configuration_descriptor" if complete
                else "partial_configuration_descriptor_membership" if configs
                else "unavailable_no_configuration_descriptors_observed"
            ),
            "active_configuration_value": active_value if active_observed else None,
            "active_configuration_value_observed": active_observed,
            "reported_configuration_count": config_count,
            "configurations_complete": complete,
            "configurations": config_rows,
            "cdc_ncm_functional_descriptor_count": ncm_count,
            "cdc_ethernet_functional_descriptor_count": ethernet_count,
            "cdc_union_descriptor_count": union_count,
            "cdc_union_slave_relation_count": union_slave_count,
            "ncm_union_relation_validation": (
                "all_observed_edges_validated"
                if union_count > 0 and all(
                    edge["ncm_union_relation_validated"]
                    for row in config_rows for edge in row["cdc_union_edges"]
                ) else "edge_observed_but_function_not_validated"
                if union_count > 0 else "no_union_edges_observed"
            ),
            "ownership_attempted": attempted,
            "ownership_established": established,
            "sidecar_inactive_confirmed_by_operator": True,
        }
        return adapted, evidence
    if status == "target_absent" and target_count == 0:
        return {
            "status": status,
            "capture": {
                "status": status, "target_count": 0,
                "target_count_source": "macos_io_usb_host_descriptor_api",
                "attachment_window": capture.get("attachment_window"),
                "host_os": "macos", "observed_at": _timestamp(capture.get("observed_at")),
            },
            "configuration_count": None, "interfaces": [],
            "ipad_ncm_network_links": None,
        }, {
            "source": "bounded_mac_standard_configuration_descriptors",
            "descriptor_membership": "target_absent",
            "configurations": [],
            "sidecar_inactive_confirmed_by_operator": True,
        }
    # Non-unique, unavailable, failed, or exclusive-ownership-denied results
    # are preserved as capture failures; never turn them into topology rows.
    return {
        "status": "query_failed",
        "capture": {
            "status": "query_failed",
            "target_count": target_count,
            "target_count_source": "macos_io_usb_host_descriptor_api",
            "attachment_window": capture.get("attachment_window"),
            "host_os": "macos",
            "observed_at": _timestamp(capture.get("observed_at")),
        },
        "configuration_count": None,
        "interfaces": [],
        "ipad_ncm_network_links": None,
    }, {
        "source": "bounded_mac_standard_configuration_descriptors",
        "descriptor_membership": "unavailable",
        "source_status": status,
        "ownership_attempted": attempted,
        "ownership_established": established,
        "sidecar_inactive_confirmed_by_operator": True,
    }


def _mac_config_summaries(value: Any, expected_count: int) -> list[dict[str, Any]]:
    if not isinstance(value, list) or len(value) != expected_count or expected_count > 16:
        raise ValueError
    keys = {
        "descriptor_index", "configuration_value", "total_length_bytes",
        "declared_interface_count", "distinct_interface_count",
        "interface_descriptor_count", "endpoint_descriptor_count", "descriptor_count",
        "class_specific_interface_descriptor_count", "union_descriptor_count",
        "ncm_functional_descriptor_count", "ethernet_functional_descriptor_count",
        "iad_descriptor_count", "other_descriptor_count",
        "interface_class_tuple_counts", "class_specific_interface_subtype_counts",
    }
    result: list[dict[str, Any]] = []
    values: set[int] = set()
    for index, row in enumerate(value):
        if not isinstance(row, dict) or set(row) != keys:
            raise ValueError
        descriptor_index = _int(row.get("descriptor_index"), maximum=15, minimum=0)
        config_value = _int(row.get("configuration_value"), maximum=255, minimum=1)
        total_length = _int(row.get("total_length_bytes"), maximum=32768, minimum=9)
        declared = _int(row.get("declared_interface_count"), maximum=255, minimum=0)
        distinct = _int(row.get("distinct_interface_count"), maximum=255, minimum=0)
        interface_descriptors = _int(row.get("interface_descriptor_count"), maximum=256, minimum=0)
        endpoints = _int(row.get("endpoint_descriptor_count"), maximum=8192, minimum=0)
        descriptor_count = _int(row.get("descriptor_count"), maximum=32768, minimum=1)
        class_specific = _int(row.get("class_specific_interface_descriptor_count"), maximum=32768, minimum=0)
        union_count = _int(row.get("union_descriptor_count"), maximum=256, minimum=0)
        ncm_count = _int(row.get("ncm_functional_descriptor_count"), maximum=256, minimum=0)
        ethernet_count = _int(row.get("ethernet_functional_descriptor_count"), maximum=256, minimum=0)
        iad_count = _int(row.get("iad_descriptor_count"), maximum=32, minimum=0)
        other_count = _int(row.get("other_descriptor_count"), maximum=32768, minimum=0)
        if (None in (descriptor_index, config_value, total_length, declared, distinct,
                     interface_descriptors, endpoints, descriptor_count, class_specific,
                     union_count, ncm_count, ethernet_count, iad_count, other_count) or
                descriptor_index != index or config_value in values or declared != distinct):
            raise ValueError
        values.add(config_value)

        tuple_rows = row.get("interface_class_tuple_counts")
        if not isinstance(tuple_rows, list) or len(tuple_rows) > 256:
            raise ValueError
        tuples: dict[str, int] = {}
        tuple_total = 0
        for item in tuple_rows:
            if not isinstance(item, dict) or set(item) != {"class", "subclass", "protocol", "count"}:
                raise ValueError
            class_code = _int(item.get("class"), maximum=255, minimum=0)
            subclass = _int(item.get("subclass"), maximum=255, minimum=0)
            protocol = _int(item.get("protocol"), maximum=255, minimum=0)
            count = _int(item.get("count"), maximum=256, minimum=1)
            if None in (class_code, subclass, protocol, count):
                raise ValueError
            key = f"{class_code:02X}/{subclass:02X}/{protocol:02X}"
            if key in tuples:
                raise ValueError
            tuples[key] = count
            tuple_total += count
        if tuple_total != interface_descriptors:
            raise ValueError

        subtype_rows = row.get("class_specific_interface_subtype_counts")
        if not isinstance(subtype_rows, list) or len(subtype_rows) > 256:
            raise ValueError
        subtypes: dict[str, int] = {}
        subtype_total = 0
        for item in subtype_rows:
            if not isinstance(item, dict) or set(item) != {"subtype", "count"}:
                raise ValueError
            subtype = _int(item.get("subtype"), maximum=255, minimum=0)
            count = _int(item.get("count"), maximum=32768, minimum=1)
            if subtype is None or count is None:
                raise ValueError
            key = f"{subtype:02X}"
            if key in subtypes:
                raise ValueError
            subtypes[key] = count
            subtype_total += count
        if (subtype_total != class_specific or
                subtypes.get("06", 0) != union_count or
                subtypes.get("1A", 0) != ncm_count or
                subtypes.get("0F", 0) != ethernet_count):
            raise ValueError
        result.append({
            "descriptor_index": descriptor_index,
            "configuration_value": config_value,
            "total_length_bytes": total_length,
            "declared_interface_count": declared,
            "distinct_interface_count": distinct,
            "interface_descriptor_count": interface_descriptors,
            "endpoint_descriptor_count": endpoints,
            "descriptor_count": descriptor_count,
            "class_specific_interface_descriptor_count": class_specific,
            "union_descriptor_count": union_count,
            "ncm_functional_descriptor_count": ncm_count,
            "ethernet_functional_descriptor_count": ethernet_count,
            "iad_descriptor_count": iad_count,
            "other_descriptor_count": other_count,
            "interface_class_tuple_counts": tuples,
            "class_specific_interface_subtype_counts": subtypes,
        })
    return result


def _mac_config_join_envelope(
    value: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Project the Mac service-tree join without treating it as active config."""
    capture = value.get("capture")
    join = value.get("config_join")
    if not isinstance(capture, dict) or not isinstance(join, dict):
        return None
    schema_generation = capture.get("schema_generation")
    if schema_generation not in {
        "mac_usb_config_join_envelope_v2",
        "mac_usb_config_join_envelope_v3",
        "mac_usb_config_join_envelope_v4",
    }:
        return None
    schema_version = schema_generation.rsplit("_v", 1)[1]
    join_schema = f"mac_usb_config_join_v{schema_version}"

    capture_keys = {
        "schema_generation", "host_os", "attachment_window", "observed_at",
        "status", "target_count", "sidecar_inactive_confirmed_by_operator",
        "service_configuration_value_observed", "service_configuration_value",
        "service_interface_node_count", "service_interface_class_match_count",
        "active_configuration_before_observed", "active_configuration_before",
        "active_configuration_after_observed", "active_configuration_after",
        "io_usb_host_exclusive_ownership_attempted",
        "io_usb_host_exclusive_ownership_established",
        "configuration_selection_sent", "device_reset_sent",
        "string_descriptors_requested", "vendor_or_class_requests_sent",
    }
    join_keys = {
        "schema", "status", "target_count", "descriptor_configuration_count",
        "configurations_complete", "service_configuration_value_observed",
        "service_configuration_value", "active_configuration_before_observed",
        "active_configuration_before", "active_configuration_after_observed",
        "active_configuration_after", "service_interface_node_count",
        "service_interface_class_match_count", "service_interface_count",
        "service_interface_records", "ncm_data_node_count",
        "ethernet_interface_count", "descriptor_union_pair_count",
        "unique_union_pair_count", "union_pairs",
        "io_usb_host_exclusive_ownership_attempted",
        "io_usb_host_exclusive_ownership_established",
        "configuration_selection_sent", "device_reset_sent",
        "string_descriptors_requested", "vendor_or_class_requests_sent",
        "observed_at",
    }
    if schema_version == "4":
        join_keys.add("configuration_summaries")
    if (set(capture) != capture_keys or set(join) != join_keys or
            capture.get("host_os") != "macos" or capture.get("status") != "complete" or
            join.get("schema") != join_schema or
            join.get("status") != "complete" or
            capture.get("sidecar_inactive_confirmed_by_operator") is not True or
            _int(capture.get("target_count"), 4096) != 1 or
            _int(join.get("target_count"), 4096) != 1 or
            capture.get("service_configuration_value_observed") is not True or
            join.get("service_configuration_value_observed") is not True or
            capture.get("active_configuration_before_observed") is not False or
            capture.get("active_configuration_after_observed") is not False or
            join.get("active_configuration_before_observed") is not False or
            join.get("active_configuration_after_observed") is not False or
            capture.get("io_usb_host_exclusive_ownership_attempted") is not True or
            capture.get("io_usb_host_exclusive_ownership_established") is not True or
            join.get("io_usb_host_exclusive_ownership_attempted") is not True or
            join.get("io_usb_host_exclusive_ownership_established") is not True or
            any(capture.get(field) is not False for field in (
                "configuration_selection_sent", "device_reset_sent",
                "string_descriptors_requested", "vendor_or_class_requests_sent",
            )) or any(join.get(field) is not False for field in (
                "configuration_selection_sent", "device_reset_sent",
                "string_descriptors_requested", "vendor_or_class_requests_sent",
            ))):
        raise ValueError

    attachment = capture.get("attachment_window")
    observed_at = _timestamp(capture.get("observed_at"))
    capture_time = _parse_datetime(capture.get("observed_at"))
    join_time = _parse_datetime(join.get("observed_at"))
    config_count = _int(join.get("descriptor_configuration_count"), 16, 1)
    service_config = _int(capture.get("service_configuration_value"), 255, 1)
    capture_node_count = _int(capture.get("service_interface_node_count"), 256)
    join_node_count = _int(join.get("service_interface_node_count"), 256)
    capture_class_match_count = _int(
        capture.get("service_interface_class_match_count"), 256
    )
    join_class_match_count = _int(
        join.get("service_interface_class_match_count"), 256
    )
    if (not isinstance(attachment, str) or not MAC_LABEL.fullmatch(attachment) or
            observed_at is None or capture_time is None or capture_time != join_time or
            config_count is None or join.get("configurations_complete") is not True or
            service_config is None or service_config != _int(
                join.get("service_configuration_value"), 255, 1
            ) or
            capture_node_count is None or capture_node_count != join_node_count or
            capture_class_match_count is None or
            capture_class_match_count != join_class_match_count):
        raise ValueError

    mac_configuration_summaries = None
    if schema_version == "4":
        mac_configuration_summaries = _mac_config_summaries(
            join.get("configuration_summaries"), config_count
        )
        if (join.get("configurations_complete") is not True or
                service_config not in {row["configuration_value"]
                                       for row in mac_configuration_summaries}):
            raise ValueError

    interfaces = join.get("service_interface_records")
    pairs = join.get("union_pairs")
    service_count = _int(join.get("service_interface_count"), 256)
    node_count = _int(join.get("service_interface_node_count"), 256)
    ncm_nodes = _int(join.get("ncm_data_node_count"), 256)
    ethernet_nodes = _int(join.get("ethernet_interface_count"), 256)
    pair_count = _int(join.get("descriptor_union_pair_count"), 256)
    unique_pair_count = _int(join.get("unique_union_pair_count"), 256)
    if (not isinstance(interfaces, list) or not isinstance(pairs, list) or
            service_count is None or node_count is None or ncm_nodes is None or
            ethernet_nodes is None or pair_count is None or unique_pair_count is None or
            service_count != len(interfaces) or node_count != len(interfaces) or
            pair_count != len(pairs) or unique_pair_count > pair_count or
            (schema_version != "4" and unique_pair_count != len(pairs)) or
            (schema_version != "4" and pair_count < 1)):
        raise ValueError

    interface_keys = {
        "configuration_value", "number", "class", "subclass", "protocol",
        "alternate_setting", "endpoint_count", "ncm_data_descendant_count",
        "ethernet_descendant_count",
    }
    rows: dict[tuple[int, int], dict[str, int]] = {}
    projected_interfaces: list[dict[str, Any]] = []
    observed_ncm = observed_ethernet = 0
    for record in interfaces:
        if not isinstance(record, dict) or set(record) != interface_keys:
            raise ValueError
        config_value = _int(record.get("configuration_value"), 255, 1)
        number = _int(record.get("number"))
        klass = _int(record.get("class"))
        subclass = _int(record.get("subclass"))
        protocol = _int(record.get("protocol"))
        alternate = _int(record.get("alternate_setting"))
        endpoints = _int(record.get("endpoint_count"), 255)
        ncm_descendants = _int(record.get("ncm_data_descendant_count"), 256)
        ethernet_descendants = _int(record.get("ethernet_descendant_count"), 256)
        if (None in (config_value, number, klass, subclass, protocol, alternate,
                     endpoints, ncm_descendants, ethernet_descendants) or
                config_value != service_config or (config_value, number) in rows):
            raise ValueError
        rows[(config_value, number)] = {
            "class": klass, "subclass": subclass, "protocol": protocol,
            "ncm": ncm_descendants, "ethernet": ethernet_descendants,
        }
        observed_ncm += ncm_descendants
        observed_ethernet += ethernet_descendants
        projected_interfaces.append({
            "interface": number, "alternate_setting": alternate,
            "endpoint_count": endpoints, "configuration_value": config_value,
            "class": f"{klass:02X}/{subclass:02X}/{protocol:02X}",
        })
    if observed_ncm != ncm_nodes or observed_ethernet != ethernet_nodes:
        raise ValueError

    pair_keys = {
        "configuration_value", "master_interface", "slave_interface",
        "control_interface_matches", "data_interface_matches",
        "ncm_data_descendant_count", "ethernet_descendant_count", "join_status",
    }
    if schema_version in {"3", "4"}:
        pair_keys.update({
            "ncm_functional_descriptor_count", "ncm_version_bcd",
            "ncm_capabilities", "ethernet_functional_descriptor_count",
            "ethernet_max_segment_size",
        })
    seen_pairs: set[tuple[int, int, int]] = set()
    edges_by_configuration: dict[int, list[dict[str, Any]]] = {}
    service_unique_pair_count = 0
    mac_config_values = ({row["configuration_value"] for row in mac_configuration_summaries}
                         if schema_version == "4" else {service_config})
    for pair in pairs:
        if not isinstance(pair, dict) or set(pair) != pair_keys:
            raise ValueError
        config_value = _int(pair.get("configuration_value"), 255, 1)
        master = _int(pair.get("master_interface"))
        slave = _int(pair.get("slave_interface"))
        control_matches = _int(pair.get("control_interface_matches"), 256)
        data_matches = _int(pair.get("data_interface_matches"), 256)
        ncm_join = _int(pair.get("ncm_data_descendant_count"), 256)
        ethernet_join = _int(pair.get("ethernet_descendant_count"), 256)
        ncm_descriptor_count = ethernet_descriptor_count = None
        ncm_version_bcd = ncm_capabilities = ethernet_max_segment = None
        if schema_version in {"3", "4"}:
            ncm_descriptor_count = _int(
                pair.get("ncm_functional_descriptor_count"), 255
            )
            ncm_version_bcd = _int(pair.get("ncm_version_bcd"), 65535)
            ncm_capabilities = _int(pair.get("ncm_capabilities"), 255)
            ethernet_descriptor_count = _int(
                pair.get("ethernet_functional_descriptor_count"), 255
            )
            ethernet_max_segment = _int(
                pair.get("ethernet_max_segment_size"), 65535
            )
        pair_id = (config_value, master, slave)
        join_status = pair.get("join_status")
        if (None in (config_value, master, slave, control_matches, data_matches,
                     ncm_join, ethernet_join) or config_value not in mac_config_values or
                (schema_version in {"3", "4"} and None in (
                    ncm_descriptor_count, ncm_version_bcd, ncm_capabilities,
                    ethernet_descriptor_count, ethernet_max_segment,
                )) or master == slave or pair_id in seen_pairs):
            raise ValueError
        if config_value == service_config:
            if (join_status != "unique" or control_matches != 1 or data_matches != 1 or
                    ncm_join != 1 or ethernet_join != 1):
                raise ValueError
            control = rows.get((config_value, master))
            data = rows.get((config_value, slave))
            if (control is None or data is None or
                    (control["class"], control["subclass"], control["protocol"]) != (2, 13, 0) or
                    (data["class"], data["subclass"], data["protocol"]) != (10, 0, 1) or
                    data["ncm"] != 1 or data["ethernet"] != 1):
                raise ValueError
            service_unique_pair_count += 1
        elif (schema_version != "4" or join_status != "not_current_configuration" or
              control_matches != 0 or data_matches != 0 or ncm_join != 0 or ethernet_join != 0):
            raise ValueError
        seen_pairs.add(pair_id)
        edge = {
            "declared_union_master": master, "slave_interfaces": [slave],
            "service_tree_join_status": join_status,
            "control_interface_matches": control_matches,
            "data_interface_matches": data_matches,
            "ncm_data_descendant_count": ncm_join,
            "ethernet_descendant_count": ethernet_join,
            "join_evidence_source": (
                "unique_same_tree_service_interface_and_ncm_ethernet_descendant_join"
                if join_status == "unique" else
                "descriptor_union_pair_not_joined_to_service_tree_for_inactive_configuration"
            ),
        }
        if schema_version in {"3", "4"}:
            edge.update({
                "ncm_functional_descriptor_count": ncm_descriptor_count,
                "ncm_version_bcd": ncm_version_bcd,
                "ncm_capabilities": ncm_capabilities,
                "ethernet_functional_descriptor_count": ethernet_descriptor_count,
                "ethernet_max_segment_size": ethernet_max_segment,
            })
        edges_by_configuration.setdefault(config_value, []).append(edge)
    if service_unique_pair_count != unique_pair_count or (ncm_nodes > 0 and service_unique_pair_count == 0):
        raise ValueError

    adapted = {
        "status": "complete",
        "capture": {
            "status": "complete", "target_count": 1,
            "target_count_source": "macos_ioregistry_config_join_api",
            "attachment_window": attachment, "host_os": "macos",
            "observed_at": observed_at,
        },
        "configuration_count": config_count, "active_configuration": None,
        "interfaces": projected_interfaces, "ipad_ncm_network_links": None,
        "interface_configuration_membership": "unknown",
    }
    if schema_version == "4":
        descriptor_configurations = []
        for summary in mac_configuration_summaries:
            config_value = summary["configuration_value"]
            config_edges = edges_by_configuration.get(config_value, [])
            union_descriptors = summary["union_descriptor_count"]
            if ((union_descriptors == 0 and config_edges) or
                    (union_descriptors > 0 and not (
                        union_descriptors <= len(config_edges) <= union_descriptors * 16
                    ))):
                raise ValueError
            descriptor_configurations.append({
                "configuration_value": config_value,
                "descriptor_index": summary["descriptor_index"],
                "service_interface_record_count": service_count if config_value == service_config else None,
                "cdc_union_descriptor_count": summary["union_descriptor_count"],
                "cdc_union_slave_relation_count": len(config_edges),
                "cdc_union_edges": config_edges,
                "service_configuration": config_value == service_config,
            })
    else:
        descriptor_configurations = [{
            "configuration_value": service_config,
            "service_interface_record_count": service_count,
            "cdc_union_descriptor_count": pair_count,
            "cdc_union_slave_relation_count": pair_count,
            "cdc_union_edges": edges_by_configuration.get(service_config, []),
            "service_configuration": True,
        }]

    evidence = {
        "source": f"macos_usb_config_join_service_tree_v{schema_version}",
        "descriptor_membership": "service_tree_configuration_membership_only",
        "active_configuration_value": None,
        "active_configuration_value_observed": False,
        "reported_configuration_count": config_count,
        "service_configuration_value": service_config,
        "service_configuration_value_observed": True,
        "configurations_complete": True,
        "configurations": descriptor_configurations,
        "cdc_ncm_functional_descriptor_count": None,
        "cdc_ethernet_functional_descriptor_count": None,
        "ncm_data_descendant_count": ncm_nodes,
        "ethernet_descendant_count": ethernet_nodes,
        "cdc_union_slave_relation_count": pair_count,
        "ncm_union_relation_validation": (
            "unique_same_tree_service_join_for_service_configuration"
            if schema_version == "4" else "unique_same_tree_service_join"
        ),
        "inactive_configuration_union_relation_scope": (
            "descriptor_only_not_joined_to_service_tree"
            if schema_version == "4" else None
        ),
        "ownership_attempted": True, "ownership_established": True,
        "sidecar_inactive_confirmed_by_operator": True,
    }
    if schema_version == "4":
        evidence["descriptor_configuration_summaries"] = mac_configuration_summaries
    return adapted, evidence


def _compare_configuration_summaries(
    mac_rows: list[dict[str, Any]] | None,
    windows_rows: list[dict[str, Any]],
) -> dict[str, Any] | None:
    if mac_rows is None:
        return None
    mac_by_value = {row["configuration_value"]: row for row in mac_rows}
    windows_by_value = {row["configuration_value"]: row for row in windows_rows}
    fields = (
        "total_length_bytes", "declared_interface_count", "distinct_interface_count",
        "interface_descriptor_count", "endpoint_descriptor_count",
        "class_specific_interface_descriptor_count", "interface_class_tuple_counts",
        "class_specific_interface_subtype_counts", "union_descriptor_count",
        "ncm_functional_descriptor_count", "ethernet_functional_descriptor_count",
        "iad_descriptor_count",
    )
    rows: list[dict[str, Any]] = []
    for config_value in sorted(set(mac_by_value) | set(windows_by_value)):
        mac_row = mac_by_value.get(config_value)
        windows_row = windows_by_value.get(config_value)
        if mac_row is None or windows_row is None:
            rows.append({
                "configuration_value": config_value,
                "relation": "mac_only" if windows_row is None else "windows_only",
                "mac_descriptor_index": mac_row.get("descriptor_index") if mac_row else None,
                "windows_descriptor_index": windows_row.get("descriptor_index") if windows_row else None,
                "physical_identity_proven": False,
            })
            continue
        differences = {
            field: {
                "mac": mac_row[field],
                "windows": windows_row[field],
                "equal": mac_row[field] == windows_row[field],
            }
            for field in fields
        }
        rows.append({
            "configuration_value": config_value,
            "relation": "projected_fields_match" if all(item["equal"] for item in differences.values())
                else "projected_fields_differ",
            "comparison_completeness": "partial_descriptor_projection",
            "uncompared_fields": ["descriptor_count", "other_descriptor_count"],
            "mac_descriptor_index": mac_row["descriptor_index"],
            "windows_descriptor_index": windows_row["descriptor_index"],
            "descriptor_index_equal": mac_row["descriptor_index"] == windows_row["descriptor_index"],
            "shape_fields": differences,
            "physical_identity_proven": False,
        })
    return {
        "scope": "per_configuration_descriptor_numeric_shape_candidates_only",
        "mac_configuration_values": sorted(mac_by_value),
        "windows_configuration_values": sorted(windows_by_value),
        "physical_identity_proven": False,
        "rows": rows,
    }


def build_comparison(
    mac_input: dict[str, Any], windows: dict[str, Any],
    relationship_input: dict[str, Any] | None = None,
) -> dict[str, Any]:
    mac_descriptor_evidence = None
    descriptor_projection = _mac_config_join_envelope(mac_input)
    if descriptor_projection is None:
        descriptor_projection = _mac_descriptor_envelope(mac_input)
    if descriptor_projection is not None:
        mac, mac_descriptor_evidence = descriptor_projection
    else:
        mac = mac_input.get("sanitized_result", mac_input)
    if not isinstance(mac, dict):
        raise ValueError
    mac_capture = mac.get("capture")
    if not isinstance(mac_capture, dict):
        raise ValueError
    windows_capture = _windows_capture_metadata(windows)
    mac_status = _enum(mac.get("status"), {
        "complete", "partial", "query_failed", "target_absent"
    })
    if mac_status is None:
        raise ValueError
    if mac.get("status") != mac_capture.get("status"):
        raise ValueError
    mac_target_count = mac_capture.get("target_count")
    if mac_status == "target_absent":
        if isinstance(mac_target_count, bool) or mac_target_count != 0 or type(mac_target_count) is not int:
            raise ValueError
    elif mac_status in {"complete", "partial"}:
        if isinstance(mac_target_count, bool) or type(mac_target_count) is not int or mac_target_count != 1:
            raise ValueError
    mac_target_count_source = _enum(mac_capture.get("target_count_source"), {
        "macos_ioregistry_io_usb_plane", "macos_io_usb_host_descriptor_api",
        "macos_ioregistry_config_join_api",
    })
    if mac_target_count_source is None:
        raise ValueError
    windows_target_count = windows_capture.get("target_count")
    accepted_windows_capture_status = {
        "complete", "legacy_v1_unlabelled",
    }
    if (windows_capture.get("status") not in accepted_windows_capture_status or
            isinstance(windows_target_count, bool) or
            type(windows_target_count) is not int or windows_target_count < 1 or
            windows_capture.get("target_count_source") not in {
                "windows_pnp", "legacy_windows_pnp_preflight"
            }):
        raise ValueError
    mac_label = mac_capture.get("attachment_window")
    windows_label = windows_capture.get("attachment_window")
    if (mac_capture.get("host_os") != "macos" or
            not isinstance(mac_label, str) or not MAC_LABEL.fullmatch(mac_label) or
            windows.get("HostOs") != "windows" or
            (windows_capture.get("schema_generation") == "capture_envelope_v1" and
                (not isinstance(windows_label, str) or not WINDOWS_LABEL.fullmatch(windows_label)))):
        raise ValueError
    relationship = _cross_capture_relationship(
        relationship_input, mac_label, windows_label
    )

    (active_windows_config, windows_shapes, windows_shape_coverage,
     windows_configuration_values, windows_configuration_summaries) = _windows_shapes(windows)
    per_configuration_shape_comparison = _compare_configuration_summaries(
        mac_descriptor_evidence.get("descriptor_configuration_summaries")
        if mac_descriptor_evidence is not None else None,
        windows_configuration_summaries,
    )
    mac_reported_configuration_count = _int(
        mac.get("configuration_count"), minimum=0
    )
    descriptor = windows.get("DescriptorCapture")
    normalized = descriptor.get("Normalized") if isinstance(descriptor, dict) else None
    descriptor_tree = (
        normalized.get("normalized_descriptor_tree")
        if isinstance(normalized, dict) else None
    )
    device_descriptor = (
        descriptor_tree.get("device")
        if isinstance(descriptor_tree, dict) else None
    )
    windows_device_configuration_count = (
        _int(device_descriptor.get("configuration_count"), minimum=0)
        if isinstance(device_descriptor, dict) else None
    )
    if mac_reported_configuration_count is None or windows_device_configuration_count is None:
        configuration_count_relation = "unknown"
    elif mac_reported_configuration_count == windows_device_configuration_count:
        configuration_count_relation = "reported_counts_match"
    else:
        configuration_count_relation = "reported_counts_differ"
    mac_configuration_count_source = (
        "mac_standard_device_descriptor"
        if mac_descriptor_evidence is not None
        else "macos_ioregistry_bNumConfigurations"
    )
    windows_configuration_count_source = (
        "windows_standard_get_descriptor"
        if windows_capture.get("schema_generation") == "capture_envelope_v1"
        else "legacy_windows_descriptor_summary"
    )
    bnum_configuration_counts_comparable = (
        mac_configuration_count_source == "mac_standard_device_descriptor"
        and windows_configuration_count_source == "windows_standard_get_descriptor"
    )
    if not bnum_configuration_counts_comparable:
        bnum_configuration_relation = "method_or_field_scope_not_comparable"
    elif mac_reported_configuration_count is None or windows_device_configuration_count is None:
        bnum_configuration_relation = "unknown"
    elif mac_reported_configuration_count == windows_device_configuration_count:
        bnum_configuration_relation = "same_value"
    else:
        bnum_configuration_relation = "different_value"
    active_mac_config = _int(mac.get("active_configuration"), minimum=1)
    mac_observed_at = _timestamp(mac_capture.get("observed_at"))
    windows_observed_at = _timestamp(windows_capture.get("observed_at"))
    mac_capture_time = _parse_datetime(mac_observed_at)
    windows_capture_time = _parse_datetime(windows_observed_at)
    capture_time_delta_seconds = None
    if mac_capture_time is not None and windows_capture_time is not None:
        capture_time_delta_seconds = round(
            (windows_capture_time - mac_capture_time).total_seconds(), 6
        )
        capture_time_order = (
            "windows_after_mac" if windows_capture_time > mac_capture_time else
            "mac_after_windows" if windows_capture_time < mac_capture_time else
            "same_capture_time"
        )
    else:
        capture_time_order = "unknown"
    raw_interfaces = mac.get("interfaces")
    mac_interface_list_present = isinstance(raw_interfaces, list)
    if not mac_interface_list_present:
        raw_interfaces = []
    mac_interfaces = [shape for item in raw_interfaces
                      if isinstance(item, dict) and (shape := _mac_shape(item)) is not None]
    mac_interface_records_rejected = (
        len(raw_interfaces) - len(mac_interfaces) if mac_interface_list_present else None
    )

    raw_mac_links = mac.get("ipad_ncm_network_links")
    mac_link_list_present = isinstance(raw_mac_links, list)
    if not mac_link_list_present:
        raw_mac_links = []
    mac_link_summaries = []
    mac_data_numbers: set[int] = set()
    mac_link_records_rejected = 0
    for link in raw_mac_links:
        if not isinstance(link, dict):
            mac_link_records_rejected += 1
            continue
        number = _int(link.get("ncm_data_interface"))
        join_status = _enum(link.get("ncm_interface_join_status"), {
            "unique_same_tree_object", "ambiguous_same_tree_object",
            "no_matching_interface_in_selected_device_tree",
        })
        summary_status = _enum(link.get("ncm_interface_summary_status"), {
            "complete", "partial", "unavailable",
        })
        interface_shape = link.get("ncm_interface_shape")
        interface_shape = _mac_shape(interface_shape) if isinstance(interface_shape, dict) else None
        unique_shape_join = (
            number is not None
            and join_status == "unique_same_tree_object"
            and summary_status == "complete"
            and interface_shape is not None
            and interface_shape["interface"] == number
        )
        record_projectable = (
            number is not None and join_status is not None and
            summary_status is not None and
            (join_status != "unique_same_tree_object" or unique_shape_join)
        )
        if not record_projectable:
            mac_link_records_rejected += 1
            continue
        if unique_shape_join:
            mac_data_numbers.add(number)
        browse_by_service = link.get("browse_status_by_service")
        if not isinstance(browse_by_service, dict):
            browse_by_service = {}
        add_events = link.get("bonjour_add_events")
        if not isinstance(add_events, dict):
            add_events = {}
        service_labels = ("companion", "rdlink", "remoted")
        control_shape_candidates = _int_list(
            link.get("same_configuration_control_shape_candidates"))
        control_candidates_relation = _enum(
            link.get("control_candidates_relation"), {
                "same_device_tree_and_configuration_only", "unavailable",
            })
        if control_shape_candidates is None:
            if control_candidates_relation is not None:
                control_candidates_relation = "unavailable"
        elif control_candidates_relation == "unavailable" and control_shape_candidates:
            control_shape_candidates = []
        link_field_sources = {
            "ncm_data_interface": ("ncm_data_interface", "macos_ioregistry"),
            "ncm_data_link_ordinal": ("ncm_data_link_ordinal", "macos_ioregistry_sorted_data_link_order"),
            "ncm_data_interface_role": ("ncm_data_interface_role", "inference_interface_class_shape_only"),
            "same_configuration_control_shape_candidates": ("same_configuration_control_shape_candidates", "macos_ioregistry_interface_class_and_configuration_shape_only"),
            "control_candidates_relation": ("control_candidates_relation", "macos_ioregistry_same_tree_candidate_relation"),
            "cdc_union_pairing": ("cdc_union_pairing", "unknown_not_read"),
            "reported_configuration_matches_active_value": ("reported_configuration_matches_active_value", "macos_ioregistry_interface_configuration_values"),
            "join_status": ("ncm_interface_join_status", "macos_ioregistry_same_tree_object_identity"),
            "interface_summary_status": ("ncm_interface_summary_status", "macos_ioregistry"),
            "ncm_interface_shape": ("ncm_interface_shape", "macos_ioregistry"),
            "ethernet_same_tree_object_count": ("ethernet_same_tree_object_count", "macos_ioregistry_same_tree_object_identity"),
            "ethernet_join_status": ("ethernet_join_status", "macos_ioregistry_same_tree_object_identity"),
            "network_interface_count": ("network_interface_count", "macos_ioregistry"),
            "up": ("up", "macos_ifconfig"),
            "running": ("running", "macos_ifconfig"),
            "link_local_ipv6": ("link_local_ipv6", "macos_ifconfig"),
            "ipv4_present": ("ipv4_present", "macos_ifconfig"),
            "ifconfig_status": ("ifconfig_status", "macos_ifconfig"),
            "browse_status": ("browse_status", "macos_dns_sd"),
            "browse_status_by_service": ("browse_status_by_service", "macos_dns_sd"),
            "browse_diagnostics_by_service": ("browse_diagnostics_by_service", "macos_dns_sd"),
            "bonjour_add_events": ("bonjour_add_events", "macos_dns_sd"),
        }
        mac_link_summaries.append({
            "ncm_data_interface": number,
            "ncm_data_link_ordinal": _int(link.get("ncm_data_link_ordinal"), 255, 1),
            "ncm_data_interface_role": _enum(link.get("ncm_data_interface_role"), {
                "ncm_data_class_shape", "other_or_unknown",
            }),
            "same_configuration_control_shape_candidates": control_shape_candidates,
            "control_candidates_relation": control_candidates_relation,
            "cdc_union_pairing": _enum(link.get("cdc_union_pairing"), {"unknown"}),
            "reported_configuration_matches_active_value": (
                link.get("reported_configuration_matches_active_value")
                if isinstance(link.get("reported_configuration_matches_active_value"), bool)
                else None
            ),
            "join_status": join_status,
            "interface_summary_status": summary_status,
            "ncm_interface_shape": interface_shape,
            "unique_same_tree_shape_join": unique_shape_join,
            "ethernet_same_tree_object_count": _int(
                link.get("ethernet_same_tree_object_count"), 255),
            "ethernet_join_status": _enum(link.get("ethernet_join_status"), {
                "none_found", "unique_same_tree_object", "ambiguous_same_tree_objects",
            }),
            "field_sources": {
                **{
                    output_name: (source if input_name in link else "unknown")
                    for output_name, (input_name, source) in link_field_sources.items()
                },
                "windows_data_interface_shape_candidates": (
                    "cross_capture_shape_candidate_comparison"),
                "windows_data_interface_active_shape_candidates": (
                    "cross_capture_shape_candidate_comparison"),
                "windows_control_shape_candidates": (
                    "cross_capture_shape_candidate_comparison"),
            },
            "up": link.get("up") if isinstance(link.get("up"), bool) else None,
            "running": link.get("running") if isinstance(link.get("running"), bool) else None,
            "link_local_ipv6": link.get("link_local_ipv6") if isinstance(link.get("link_local_ipv6"), bool) else None,
            "ipv4_present": link.get("ipv4_present") if isinstance(link.get("ipv4_present"), bool) else None,
            "ifconfig_status": link.get("ifconfig_status") if link.get("ifconfig_status") in {"complete", "partial", "unavailable"} else None,
            "browse_status": link.get("browse_status") if link.get("browse_status") in {"bounded_window_elapsed", "partial", "unavailable"} else None,
            "browse_status_by_service": {
                service: _enum(browse_by_service.get(service), {
                    "window_elapsed", "missing_startup", "unexpected_output",
                    "output_limit", "forced_termination", "process_exited_early",
                    "command_error", "error",
                }) for service in service_labels
            },
            "bonjour_add_events": {
                service: _int(add_events.get(service), 65535)
                for service in service_labels
            },
        })

    shape_candidates = []
    for mac_shape in mac_interfaces:
        same_number = [item for item in windows_shapes
                       if item["interface"] == mac_shape["interface"]]
        same_shape = [item for item in same_number
                      if item["class_subclass_protocol"] == mac_shape["class_subclass_protocol"]
                      and item["alternate_setting"] == mac_shape["alternate_setting"]
                      and item["endpoint_count"] == mac_shape["endpoint_count"]]
        active_same_number = [item for item in same_number
                              if item["configuration_value"] == active_windows_config]
        active_same_shape = [item for item in same_shape
                             if item["configuration_value"] == active_windows_config]
        mac_reported_config = mac_shape["reported_configuration_value"]
        shape_candidates.append({
            "mac_interface": mac_shape,
            # IORegistry's reported configuration value is a property match,
            # not proof that this interface belongs to the active descriptor tree.
            "mac_reported_configuration_matches_active": (
                mac_reported_config == active_mac_config
                if active_mac_config is not None else None
            ),
            "mac_interface_number_seen_in_unique_ncm_link_join": mac_shape["interface"] in mac_data_numbers,
            "windows_same_number_candidates": same_number,
            "windows_same_number_and_shape_candidates": same_shape,
            "windows_active_configuration_same_number_candidates": active_same_number,
            "windows_active_configuration_same_number_and_shape_candidates": active_same_shape,
            "match_scope": "interface_number_class_alt_endpoint_count_only",
        })

    mac_ncm_shape_rows = [
        row for row in shape_candidates
        if row["mac_interface_number_seen_in_unique_ncm_link_join"]
    ]
    shape_match_summary = {
        "mac_interface_rows_considered": len(shape_candidates),
        "mac_rows_with_any_same_number_shape_candidate": sum(
            bool(row["windows_same_number_and_shape_candidates"])
            for row in shape_candidates
        ),
        "mac_rows_with_active_same_number_shape_candidate": sum(
            bool(row["windows_active_configuration_same_number_and_shape_candidates"])
            for row in shape_candidates
        ),
        "mac_rows_with_no_same_number_candidate": sum(
            not row["windows_same_number_candidates"]
            for row in shape_candidates
        ),
        "mac_ncm_data_rows_considered": len(mac_ncm_shape_rows),
        "mac_ncm_data_rows_with_any_same_number_shape_candidate": sum(
            bool(row["windows_same_number_and_shape_candidates"])
            for row in mac_ncm_shape_rows
        ),
        "mac_ncm_data_rows_with_active_same_number_shape_candidate": sum(
            bool(row["windows_active_configuration_same_number_and_shape_candidates"])
            for row in mac_ncm_shape_rows
        ),
    }

    shape_rows_by_interface: dict[int, list[dict[str, Any]]] = {}
    for row in shape_candidates:
        interface_number = row["mac_interface"]["interface"]
        shape_rows_by_interface.setdefault(interface_number, []).append(row)

    def collect_windows_candidates(
        rows: list[dict[str, Any]], field: str,
    ) -> list[dict[str, Any]]:
        projected: list[dict[str, Any]] = []
        for row in rows:
            for candidate in row[field]:
                if candidate not in projected:
                    projected.append(candidate)
        return projected

    for link in mac_link_summaries:
        data_number = link["ncm_data_interface"]
        data_shape = link["ncm_interface_shape"]
        data_configuration = (
            data_shape["reported_configuration_value"]
            if isinstance(data_shape, dict) else None
        )
        data_rows = [
            row for row in shape_rows_by_interface.get(data_number, [])
            if row["mac_interface"]["reported_configuration_value"] == data_configuration
        ] if data_number is not None and data_configuration is not None else []
        link["windows_data_interface_shape_candidates"] = collect_windows_candidates(
            data_rows, "windows_same_number_and_shape_candidates")
        link["windows_data_interface_active_shape_candidates"] = collect_windows_candidates(
            data_rows, "windows_active_configuration_same_number_and_shape_candidates")

        control_crosswalk: list[dict[str, Any]] = []
        if (link["control_candidates_relation"] ==
                "same_device_tree_and_configuration_only" and
                data_configuration is not None):
            for control_number in link["same_configuration_control_shape_candidates"] or []:
                control_rows = [
                    row for row in shape_rows_by_interface.get(control_number, [])
                    if row["mac_interface"]["reported_configuration_value"] == data_configuration
                    and row["mac_interface"]["class_subclass_protocol"] == "02/0D/00"
                ]
                control_crosswalk.append({
                    "mac_control_interface_number": control_number,
                    "mac_control_shape_record_count": len(control_rows),
                    "windows_same_number_and_shape_candidates": collect_windows_candidates(
                        control_rows, "windows_same_number_and_shape_candidates"),
                    "windows_active_configuration_same_number_and_shape_candidates": (
                        collect_windows_candidates(
                            control_rows,
                            "windows_active_configuration_same_number_and_shape_candidates")),
                })
        link["windows_control_shape_candidates"] = control_crosswalk
        link["cross_host_shape_match_scope"] = (
            "interface_number_class_alt_endpoint_count_candidates_only")

    raw_union_functions = windows.get("CdcUnionFunctionPdoCandidates")
    union_function_list_present = isinstance(raw_union_functions, list)
    if not union_function_list_present:
        raw_union_functions = []
    all_union_functions = []
    union_function_records_rejected = 0
    for function in raw_union_functions:
        if not isinstance(function, dict):
            union_function_records_rejected += 1
            continue
        function_config = _int(function.get("ConfigurationValue"))
        control_interface = _int(function.get("ControlInterfaceNumber"))
        data_interface = _int(function.get("DataInterfaceNumber"))
        if (function_config is None or control_interface is None or
                data_interface is None or control_interface == data_interface):
            union_function_records_rejected += 1
            continue
        classification = function.get("Classification")
        if isinstance(classification, dict):
            classification = classification.get("value")
        mac_ncm_number_matches = [
            link["ncm_data_interface"] for link in mac_link_summaries
            if (link["unique_same_tree_shape_join"] and
                link["ncm_data_interface"] == data_interface)
        ]
        all_union_functions.append({
            "configuration_value": function_config,
            "configuration_is_active": (
                function_config == active_windows_config
                if active_windows_config is not None else None
            ),
            "control_interface": control_interface,
            "data_interface": data_interface,
            "classification": _enum(classification, {
                "local_descriptor_shape_only",
                "union_relation_not_validated_as_ncm_function",
            }),
            "pdo_candidate_observation": _enum(function.get("PdoCandidateObservation"), {
                "same_pdo_candidate_matches_both_union_interfaces",
                "ambiguous_present_pdo_candidates",
                "one_parent_matched_present_pdo_candidate_per_union_interface",
                "union_edge_observed_but_complete_present_pdo_pair_not_observed",
            }),
            "snapshot_complete_for_candidate_join": function.get("SnapshotCompleteForCandidateJoin") is True,
            "control_child_container_id_comparison": _container_candidate_summary(
                function.get("ControlChildCandidates")
            ),
            "data_child_container_id_comparison": _container_candidate_summary(
                function.get("DataChildCandidates")
            ),
            "mac_ncm_data_interface_number_matches": mac_ncm_number_matches,
            "mac_match_scope": "interface_number_only_candidate" if mac_ncm_number_matches else "none",
            "association": "candidate_only",
        })
    active_union_functions = [
        function for function in all_union_functions
        if function["configuration_is_active"] is True
    ]
    if mac_descriptor_evidence is not None and "configurations" in mac_descriptor_evidence:
        windows_relation_candidates = []
        for config in mac_descriptor_evidence["configurations"]:
            for edge in config["cdc_union_edges"]:
                for slave in edge["slave_interfaces"]:
                    matches = [
                        {
                            "configuration_value": row["configuration_value"],
                            "control_interface": row["control_interface"],
                            "data_interface": row["data_interface"],
                            "configuration_is_active": row["configuration_is_active"],
                            "classification": row["classification"],
                        }
                        for row in all_union_functions
                        if row["configuration_value"] == config["configuration_value"]
                        and row["control_interface"] == edge["declared_union_master"]
                        and row["data_interface"] == slave
                    ]
                    windows_relation_candidates.append({
                        "mac_configuration_value": config["configuration_value"],
                        "mac_union_master_interface": edge["declared_union_master"],
                        "mac_union_slave_interface": slave,
                        "windows_same_configuration_and_interface_number_candidates": matches,
                        "association_scope": "numeric_configuration_and_interface_shape_candidate_only",
                        "physical_identity_proven": False,
                    })
        mac_descriptor_evidence["windows_union_relation_candidates"] = windows_relation_candidates
        mac_descriptor_evidence["windows_union_candidate_inventory_present"] = union_function_list_present
    union_function_coverage = {
        "list_present": union_function_list_present,
        "records_seen": len(raw_union_functions) if union_function_list_present else None,
        "records_accepted": len(all_union_functions),
        "records_rejected": union_function_records_rejected,
        "coverage_state": _record_coverage_state(
            list_present=union_function_list_present,
            records_seen=len(raw_union_functions) if union_function_list_present else None,
            records_rejected=union_function_records_rejected,
        ),
        "all_provided_records_projected": (
            union_function_list_present and len(raw_union_functions) > 0 and
            union_function_records_rejected == 0
        ),
    }
    mac_link_coverage = {
        "list_present": mac_link_list_present,
        "records_seen": len(raw_mac_links) if mac_link_list_present else None,
        "records_accepted": (
            len(raw_mac_links) - mac_link_records_rejected
            if mac_link_list_present else 0
        ),
        "records_rejected": mac_link_records_rejected,
        "coverage_state": _record_coverage_state(
            list_present=mac_link_list_present,
            records_seen=len(raw_mac_links) if mac_link_list_present else None,
            records_rejected=mac_link_records_rejected,
            target_absent=mac_status == "target_absent",
        ),
        "all_provided_records_projected": (
            mac_link_list_present and len(raw_mac_links) > 0 and
            mac_link_records_rejected == 0 and mac_status != "target_absent"
        ),
    }

    return {
        "comparison_scope": "sanitized_host_local_usb_shape_comparison",
        "interpretation": "Mac host-local USB topology is projected from validated source-specific evidence; service-tree membership is distinct from USB descriptor-bus membership. Cross-host identity, route, admission, and media are not proven.",
        "mac_capture": {
            "attachment_window": mac_label,
            "observed_at": mac_observed_at,
            "status": mac_status,
            "target_count": mac_target_count,
            "target_count_source": mac_target_count_source,
            "active_configuration_value": active_mac_config,
            "reported_configuration_count": {
                "value": mac_reported_configuration_count,
                "source": mac_configuration_count_source,
            },
            "interface_configuration_values_match_active": _enum(
                mac.get("interface_configuration_membership"), {
                    "all_interface_configuration_values_match_active",
                    "interface_configuration_values_do_not_all_match_active",
                    "unknown",
                }
            ),
            "descriptor_membership": (
                mac_descriptor_evidence.get("descriptor_membership")
                if mac_descriptor_evidence is not None else "unknown"
            ),
        },
        "mac_usb_descriptor_evidence": mac_descriptor_evidence,
        "mac_descriptor_property_inventory": _mac_descriptor_inventory(mac),
        "windows_capture": {
            "schema_generation": windows_capture.get("schema_generation"),
            "attachment_window": windows_label,
            "observed_at": windows_observed_at,
            "status": _enum(windows_capture.get("status"), {
                "complete", "legacy_v1_unlabelled",
            }),
            "target_count": windows_target_count,
            "target_count_source": _enum(windows_capture.get("target_count_source"), {
                "windows_pnp", "legacy_windows_pnp_preflight",
            }),
            "active_configuration_value": active_windows_config,
            "device_descriptor_configuration_count": {
                "value": windows_device_configuration_count,
                "source": "windows_standard_get_descriptor",
            },
            "advertised_configuration_values": windows_configuration_values,
            "active_configuration_value_present_in_descriptor_tree": (
                active_windows_config in windows_configuration_values
                if (active_windows_config is not None and
                    windows_shape_coverage["all_provided_records_projected"])
                else None
            ),
            "snapshot_atomic": windows.get("SnapshotAtomic") is True,
        },
        "reported_configuration_count_relation": configuration_count_relation,
        "per_configuration_descriptor_shape_comparison": per_configuration_shape_comparison,
        "standard_device_descriptor_bNumConfigurations_comparison": {
            "mac_value": mac_reported_configuration_count,
            "mac_source": mac_configuration_count_source,
            "windows_value": windows_device_configuration_count,
            "windows_source": windows_configuration_count_source,
            "same_standard_device_descriptor_field": bnum_configuration_counts_comparable,
            "relation": bnum_configuration_relation,
            "physical_device_continuity_proven": False,
        },
        "shape_record_coverage": {
            "mac_interface_summaries": {
                "list_present": mac_interface_list_present,
                "records_seen": len(raw_interfaces) if mac_interface_list_present else None,
                "records_accepted": len(mac_interfaces),
                "records_rejected": mac_interface_records_rejected,
                "coverage_state": _record_coverage_state(
                    list_present=mac_interface_list_present,
                    records_seen=len(raw_interfaces) if mac_interface_list_present else None,
                    records_rejected=mac_interface_records_rejected,
                    target_absent=mac_status == "target_absent",
                ),
                "all_provided_records_projected": (
                    mac_interface_list_present and len(raw_interfaces) > 0 and
                    mac_interface_records_rejected == 0 and mac_status != "target_absent"
                ),
            },
            "windows_descriptor_shapes": windows_shape_coverage,
            "windows_cdc_union_functions": union_function_coverage,
            "mac_ncm_links": mac_link_coverage,
        },
        "capture_time_delta_seconds_windows_minus_mac": capture_time_delta_seconds,
        "capture_time_order": capture_time_order,
        "cross_capture_relationship": relationship,
        "physical_device_continuity_proven": False,
        "mac_ncm_links": mac_link_summaries,
        "interface_shape_match_summary": shape_match_summary,
        "mac_to_windows_shape_candidates": shape_candidates,
        "windows_active_configuration_interfaces": [
            item for item in windows_shapes if item["configuration_value"] == active_windows_config
        ],
        "windows_active_configuration_cdc_union_candidates": active_union_functions,
        "windows_all_configuration_cdc_union_candidates": all_union_functions,
        "windows_ncm_negotiation_verified": windows.get("NcmNegotiationVerified") is True,
        "sidecar_route_verified": windows.get("SidecarRouteVerified") is True,
        "sidecar_admission_verified": windows.get("SidecarAdmissionVerified") is True,
        "media_readiness_verified": windows.get("MediaReadinessVerified") is True,
        "frame_delivery_verified": windows.get("FrameDeliveryVerified") is True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mac-json", required=True)
    parser.add_argument("--windows-json", required=True)
    parser.add_argument(
        "--relationship-json",
        help="optional label-bound operator handoff record; never proves device identity",
    )
    args = parser.parse_args()
    try:
        result = build_comparison(_read_object(Path(args.mac_json)),
                                  _read_object(Path(args.windows_json)),
                                  _read_object(Path(args.relationship_json))
                                  if args.relationship_json else None)
    except Exception:
        print("USB snapshot comparison failed; input details were not emitted.", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
