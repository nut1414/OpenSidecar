#!/usr/bin/env python3
"""Print a privacy-preserving snapshot of the reference Mac's USB iPad/NCM state.

Run on the reference Mac with Python 3, either directly or by piping this file
to ``python3 -`` over the repository-pinned Windows OpenSSH connection. The
script performs only IORegistry reads, ``ifconfig`` reads, and bounded DNS-SD
browse operations. It does not issue USB control requests, change USB mode,
select a configuration, start/stop Sidecar, request sudo, or write files.

Raw IORegistry, interface, and DNS-SD output stays in memory. The JSON output
contains only normalized USB interface fields, candidate-only interface
shape relationships, booleans, service Add-event counts, counts of
descriptor-named properties, and the counts/lengths of those properties whose
values are byte arrays. Descriptor property names and bytes remain in memory
and are never printed. It never
prints serials, device paths, interface names, MAC/IP addresses, hostnames,
service instance names, ports, TXT values, or raw logs/packets.

The IOUSB-plane AppleUSBDevice and IOService-plane IOUSBHostDevice candidates
are compared internally by location ID and USB address. Only match booleans and
a bounded status enum are returned; these transient keys are never emitted.
Even a two-key match is a same-capture candidate, not proof of persistent
physical identity across unplug/re-enumeration.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import selectors
import signal
import subprocess
import sys
import time
from datetime import datetime
from collections import Counter
from typing import Any


VID = 0x05AC
PID = 0x12AB
NCM_CLASS = "AppleUSBNCMData"
NETWORK_INTERFACE_CLASS = "IOEthernetInterface"
USB_DEVICE_CLASS = "IOUSBHostDevice"
SERVICES = {
    "companion": "_companion-link._tcp",
    "rdlink": "_rdlink._tcp",
    "remoted": "_remoted._tcp",
}
BROWSE_SECONDS = 4
MAX_IOREG_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_IFCONFIG_OUTPUT_BYTES = 1024 * 1024
MAX_DNSSD_OUTPUT_BYTES = 64 * 1024


class _OutputLimitExceeded(RuntimeError):
    pass


def _pump_stdout(process: subprocess.Popen, selector: selectors.BaseSelector,
                 output: bytearray, deadline: float,
                 max_output_bytes: int) -> bool:
    """Read stdout up to a deadline and hard byte limit; return true at EOF."""
    while selector.get_map():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        events = selector.select(remaining)
        if not events:
            return False
        for key, _ in events:
            chunk = os.read(key.fd, min(65536, max_output_bytes + 1 - len(output)))
            if not chunk:
                selector.unregister(key.fileobj)
                continue
            if len(output) + len(chunk) > max_output_bytes:
                raise _OutputLimitExceeded("subprocess_output_limit")
            output.extend(chunk)
    return True


def _stop_process(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.kill()
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        pass


def _run(command: list[str], timeout: float = 20,
         max_output_bytes: int = MAX_IFCONFIG_OUTPUT_BYTES
         ) -> subprocess.CompletedProcess:
    process = subprocess.Popen(command, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL)
    output = bytearray()
    with selectors.DefaultSelector() as selector:
        assert process.stdout is not None
        selector.register(process.stdout, selectors.EVENT_READ)
        try:
            eof = _pump_stdout(process, selector, output,
                               time.monotonic() + timeout, max_output_bytes)
            if not eof:
                raise subprocess.TimeoutExpired(command, timeout)
            returncode = process.wait(timeout=1)
        except BaseException:
            _stop_process(process)
            raise
    return subprocess.CompletedProcess(command, returncode, bytes(output), b"")


def _ioreg(plane: str) -> list[tuple[dict[str, Any], dict[str, Any] | None]]:
    result = _run(["/usr/sbin/ioreg", "-a", "-p", plane, "-l"],
                  max_output_bytes=MAX_IOREG_OUTPUT_BYTES)
    if result.returncode:
        raise RuntimeError("ioreg_failed")
    root = plistlib.loads(result.stdout)
    records: list[tuple[dict[str, Any], dict[str, Any] | None]] = []

    def visit(node: Any, parent: dict[str, Any] | None = None) -> None:
        if isinstance(node, dict):
            records.append((node, parent))
            children = node.get("IORegistryEntryChildren", [])
            if isinstance(children, list):
                for child in children:
                    visit(child, node)
        elif isinstance(node, list):
            for child in node:
                visit(child, parent)

    visit(root)
    return records


def _integer(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return None
    if isinstance(value, (bytes, bytearray)) and 1 <= len(value) <= 8:
        return int.from_bytes(value, "little")
    return None


def _property_int(node: dict[str, Any], *keys: str) -> int | None:
    for key in keys:
        if key in node:
            value = _integer(node[key])
            if value is not None:
                return value
    return None


def _is_ipad_usb_device(node: dict[str, Any], expected_class: str) -> bool:
    if node.get("IOObjectClass") != expected_class:
        return False
    product_name_matches = any(
        isinstance(value, str) and "ipad" in value.lower()
        for key, value in node.items()
        if "product name" in key.lower()
    )
    vendor = _property_int(node, "idVendor", "IOVendor")
    product = _property_int(node, "idProduct")
    return product_name_matches and vendor == VID and product == PID


def _descendants(node: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []

    def visit(current: dict[str, Any]) -> None:
        found.append(current)
        children = current.get("IORegistryEntryChildren", [])
        if isinstance(children, list):
            for child in children:
                if isinstance(child, dict):
                    visit(child)

    visit(node)
    return found


def _interface_summary(node: dict[str, Any]) -> dict[str, Any]:
    number = _property_int(node, "bInterfaceNumber", "USB Interface Number")
    klass = _property_int(node, "bInterfaceClass", "USB Interface Class")
    subclass = _property_int(node, "bInterfaceSubClass", "USB Interface Subclass")
    protocol = _property_int(node, "bInterfaceProtocol", "USB Interface Protocol")
    alternate = _property_int(node, "bAlternateSetting", "USB Alternate Setting")
    endpoints = _property_int(node, "bNumEndpoints", "USB Number of Endpoints")
    return {
        "interface": number,
        "class": None if None in (klass, subclass, protocol) else
            "%02x/%02x/%02x" % (klass, subclass, protocol),
        "alternate_setting": alternate,
        "endpoint_count": endpoints,
        "configuration_value": _property_int(
            node, "bConfigurationValue", "USB Configuration Value",
            "Configuration Value"),
    }


def _same_target_join(usb_device: dict[str, Any],
                      service_device: dict[str, Any]) -> dict[str, Any]:
    """Compare transient cross-plane keys without emitting their values."""
    usb_location = _property_int(usb_device, "locationID", "USB Location ID")
    service_location = _property_int(service_device, "locationID", "USB Location ID")
    usb_address = _property_int(usb_device, "USB Address", "USBAddress")
    service_address = _property_int(service_device, "USB Address", "USBAddress")
    location_match = (usb_location == service_location
                      if usb_location is not None and service_location is not None
                      else None)
    address_match = (usb_address == service_address
                     if usb_address is not None and service_address is not None
                     else None)

    if location_match is False or address_match is False:
        status = "key_mismatch"
    elif location_match is True and address_match is True:
        status = "location_and_address_match_candidate"
    elif location_match is True:
        status = "location_match_only_candidate"
    elif address_match is True:
        status = "address_match_only_candidate"
    else:
        status = "insufficient_keys"

    plugin_types = usb_device.get("IOCFPlugInTypes")
    iousb_plugin_advertised = (
        any(isinstance(value, str) and "IOUSBLib.bundle" in value
            for value in plugin_types.values())
        if isinstance(plugin_types, dict) else None
    )
    return {
        "status": status,
        "location_id_match": location_match,
        "usb_address_match": address_match,
        "iousb_plugin_advertised": iousb_plugin_advertised,
    }


def _descriptor_property_inventory(nodes: list[dict[str, Any]]) -> dict[str, Any]:
    """Count descriptor-named properties by fixed node scope, without values."""
    property_count = 0
    binary_lengths: list[int] = []
    node_scope_counts = {
        "device": 0,
        "interface": 0,
        "ncm_data": 0,
        "ethernet_interface": 0,
        "other": 0,
    }
    descriptor_property_counts = {scope: 0 for scope in node_scope_counts}
    binary_property_counts = {scope: 0 for scope in node_scope_counts}
    for node in nodes:
        object_class = node.get("IOObjectClass")
        scope = {
            "AppleUSBDevice": "device",
            USB_DEVICE_CLASS: "device",
            "IOUSBHostInterface": "interface",
            NCM_CLASS: "ncm_data",
            NETWORK_INTERFACE_CLASS: "ethernet_interface",
        }.get(object_class, "other")
        node_scope_counts[scope] += 1
        for key, value in node.items():
            if not isinstance(key, str) or "descriptor" not in key.lower():
                continue
            property_count += 1
            descriptor_property_counts[scope] += 1
            if isinstance(value, (bytes, bytearray)):
                binary_lengths.append(len(value))
                binary_property_counts[scope] += 1
    return {
        "node_count": len(nodes),
        "node_scope_counts": node_scope_counts,
        "descriptor_named_property_count": property_count,
        "descriptor_named_property_counts_by_scope": descriptor_property_counts,
        "binary_property_count": len(binary_lengths),
        "binary_property_counts_by_scope": binary_property_counts,
        "binary_property_lengths": sorted(binary_lengths),
        "source": "macos_ioregistry_property_names_and_value_types",
    }


def _ancestor(node: dict[str, Any], parents: dict[int, dict[str, Any] | None],
              predicate) -> dict[str, Any] | None:
    current: dict[str, Any] | None = node
    for _ in range(100):
        if current is None:
            break
        if predicate(current):
            return current
        current = parents.get(id(current))
    return None


def _ifconfig_summary(interface_name: str) -> dict[str, Any]:
    try:
        result = _run(["/sbin/ifconfig", interface_name], timeout=5)
    except Exception:
        return {
            "read_status": "error", "up": None, "running": None,
            "link_local_ipv6": None, "ipv4_present": None,
        }
    output = result.stdout.decode("utf-8", "replace") if result.returncode == 0 else ""
    first_line = output.splitlines()[0] if output else ""
    flags: set[str] = set()
    if "<" in first_line and ">" in first_line:
        flags = set(first_line.split("<", 1)[1].split(">", 1)[0].split(","))
    return {
        "read_status": "complete" if result.returncode == 0 else "error",
        "up": "UP" in flags if result.returncode == 0 else None,
        "running": "RUNNING" in flags if result.returncode == 0 else None,
        "link_local_ipv6": any("inet6 fe80:" in line for line in output.splitlines())
            if result.returncode == 0 else None,
        "ipv4_present": any(line.strip().startswith("inet ") for line in output.splitlines())
            if result.returncode == 0 else None,
    }


def _all_observations(values: list[bool | None]) -> bool | None:
    if not values:
        return None
    if any(value is False for value in values):
        return False
    if any(value is None for value in values):
        return None
    return True


def _any_observations(values: list[bool | None]) -> bool | None:
    if not values:
        return None
    if any(value is True for value in values):
        return True
    if any(value is None for value in values):
        return None
    return False


def _browse_add_count(interface_name: str, service_type: str
                      ) -> tuple[int, str, dict[str, int | bool]]:
    process = subprocess.Popen(
        ["/usr/bin/dns-sd", "-i", interface_name, "-B", service_type, "local."],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    output = bytearray()
    bounded_window = False
    forced_termination = False
    output_limited = False
    with selectors.DefaultSelector() as selector:
        assert process.stdout is not None
        selector.register(process.stdout, selectors.EVENT_READ)
        try:
            try:
                eof = _pump_stdout(process, selector, output,
                                   time.monotonic() + BROWSE_SECONDS,
                                   MAX_DNSSD_OUTPUT_BYTES)
            except _OutputLimitExceeded:
                output_limited = True
                eof = False
            if not eof and not output_limited:
                bounded_window = True
                process.send_signal(signal.SIGINT)
                try:
                    eof = _pump_stdout(process, selector, output,
                                       time.monotonic() + 2,
                                       MAX_DNSSD_OUTPUT_BYTES)
                except _OutputLimitExceeded:
                    output_limited = True
                    eof = False
                if not eof and not output_limited:
                    forced_termination = True
                    _stop_process(process)
            if output_limited:
                _stop_process(process)
            returncode = process.wait(timeout=1)
        except Exception:
            _stop_process(process)
            raise

    escaped_type = re.escape(service_type.encode("ascii"))
    browse_pattern = re.compile(
        rb"^Browsing for " + escaped_type + rb"\.local\.?$"
    )
    event_pattern = re.compile(
        rb"^\s*\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+"
        rb"(?P<event>Add|Rmv)\s+\d+\s+-?\d+\s+local\.\s+"
        + escaped_type + rb"\.\s+(?P<instance>\S.*)$"
    )
    add_count = 0
    event_row_count = 0
    unexpected_output = False
    unclassified_line_count = 0
    unclassified_timestamp_shaped_count = 0
    unclassified_browse_prefix_count = 0
    unclassified_lifecycle_marker_count = 0
    unclassified_error_code_shape_count = 0
    unclassified_other_count = 0
    startup_seen = False
    for line in bytes(output).splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if browse_pattern.fullmatch(stripped):
            startup_seen = True
        elif (stripped.startswith(b"DATE:")
              or stripped.endswith(b"...STARTING...")
              or stripped.endswith(b"...STOPPING...")
              or stripped.startswith(b"Timestamp")
              or set(stripped) <= {ord("-"), ord(" ")}):
            continue
        elif match := event_pattern.fullmatch(line):
            event_row_count += 1
            if match.group("event") == b"Add":
                add_count += 1
        else:
            unexpected_output = True
            unclassified_line_count += 1
            if re.match(rb"^\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\s|$)", stripped):
                unclassified_timestamp_shaped_count += 1
            elif stripped.startswith(b"Browsing for "):
                unclassified_browse_prefix_count += 1
            elif (stripped.startswith(b"...") or b"STARTING" in stripped
                  or b"STOPPING" in stripped):
                unclassified_lifecycle_marker_count += 1
            elif re.fullmatch(rb"Error code [0-9]+", stripped):
                # Apple dns-sd's browse callback prints this fixed form when
                # the callback carries an error. Count its shape only: retain
                # unexpected_output and never expose the numeric error code.
                unclassified_error_code_shape_count += 1
            else:
                unclassified_other_count += 1
    if output_limited:
        status = "output_limit"
    elif forced_termination:
        status = "forced_termination"
    elif unexpected_output:
        status = "unexpected_output"
    elif not bounded_window:
        # Missing startup is meaningful only after the full requested browse
        # interval elapsed. Otherwise preserve the more actionable process
        # termination/error classification instead of hiding it as silence.
        status = "process_exited_early" if returncode == 0 else "command_error"
    elif returncode not in (0, -signal.SIGINT, 128 + signal.SIGINT):
        status = "command_error"
    elif not startup_seen:
        status = "missing_startup"
    else:
        status = "window_elapsed"
    return add_count, status, {
        "startup_marker_seen": startup_seen,
        "parsed_event_row_count": event_row_count,
        "unclassified_nonempty_line_count": unclassified_line_count,
        "unclassified_timestamp_shaped_count": unclassified_timestamp_shaped_count,
        "unclassified_browse_prefix_count": unclassified_browse_prefix_count,
        "unclassified_lifecycle_marker_count": unclassified_lifecycle_marker_count,
        "unclassified_error_code_shape_count": unclassified_error_code_shape_count,
        "unclassified_other_count": unclassified_other_count,
    }


def _capture_metadata(status: str, target_count: int | None,
                      attachment_window: str | None,
                      configuration_count: int | None = None,
                      active_configuration: int | None = None,
                      service_tree_target_count: int | None = None,
                      source_query_intervals: dict[str, Any] | None = None) -> dict[str, Any]:
    service_query = (source_query_intervals or {}).get("io_service_plane", {})
    service_tree_source = (
        "macos_ioregistry_io_service_plane"
        if service_tree_target_count is not None or
        service_query.get("status") not in (None, "not_queried", "not_started")
        else "not_queried"
    )
    return {
        "host_os": "macos",
        "observed_at": datetime.now().astimezone().isoformat(timespec="milliseconds"),
        "attachment_window": attachment_window,
        "target_count": target_count,
        "target_count_source": "macos_ioregistry_io_usb_plane",
        "service_tree_target_count": service_tree_target_count,
        "service_tree_target_count_source": service_tree_source,
        "source_query_intervals": source_query_intervals or {},
        "status": status,
        "configuration_count": {
            "value": configuration_count,
            "source": "macos_ioregistry",
        },
        "active_configuration": {
            "value": active_configuration,
            "source": "macos_ioregistry",
        },
    }


def _timed_ioreg(plane: str, intervals: dict[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any] | None]]:
    key = "io_usb_plane" if plane == "IOUSB" else "io_service_plane"
    interval: dict[str, Any] = {
        "started_at": datetime.now().astimezone().isoformat(timespec="milliseconds"),
        "completed_at": None,
        "source": f"macos_ioregistry_{key}",
        "status": "running",
    }
    intervals[key] = interval
    try:
        records = _ioreg(plane)
    except Exception:
        interval["status"] = "error"
        raise
    else:
        interval["status"] = "complete"
        return records
    finally:
        interval["completed_at"] = datetime.now().astimezone().isoformat(timespec="milliseconds")


def collect(attachment_window: str | None = None) -> dict[str, Any]:
    source_query_intervals: dict[str, Any] = {
        "io_usb_plane": {"status": "not_started"},
        "io_service_plane": {"status": "not_queried"},
    }
    try:
        usb_records = _timed_ioreg("IOUSB", source_query_intervals)
    except Exception:
        return {
            "capture": _capture_metadata("read_error", None, attachment_window,
                                           source_query_intervals=source_query_intervals),
            "status": "query_failed",
            "details_emitted": False,
        }
    usb_devices = [
        node for node, _ in usb_records
        if _is_ipad_usb_device(node, "AppleUSBDevice")
    ]
    if len(usb_devices) != 1:
        status = "target_absent" if not usb_devices else "target_count_mismatch"
        return {
            "capture": _capture_metadata(status, len(usb_devices), attachment_window,
                                           source_query_intervals=source_query_intervals),
            "status": status,
            "ipad_usb_device_count": len(usb_devices),
        }
    usb_device = usb_devices[0]
    configuration_count = _property_int(usb_device, "bNumConfigurations")
    active_configuration = _property_int(usb_device, "kUSBCurrentConfiguration")

    try:
        service_records = _timed_ioreg("IOService", source_query_intervals)
    except Exception:
        return {
            "capture": _capture_metadata("read_error", len(usb_devices),
                                           attachment_window, configuration_count,
                                           active_configuration,
                                           source_query_intervals=source_query_intervals),
            "status": "query_failed",
            "details_emitted": False,
        }
    service_parents = {id(node): parent for node, parent in service_records}
    service_devices = [
        node for node, _ in service_records
        if _is_ipad_usb_device(node, USB_DEVICE_CLASS)
    ]
    if len(service_devices) != 1:
        status = ("service_tree_target_absent" if not service_devices
                  else "service_tree_target_count_mismatch")
        return {"capture": _capture_metadata(status, len(usb_devices), attachment_window,
                                               configuration_count, active_configuration,
                                               len(service_devices), source_query_intervals),
                "status": status,
                "ipad_usb_device_count": len(service_devices)}
    service_device = service_devices[0]
    target_join = _same_target_join(usb_device, service_device)
    device_descendants = _descendants(service_device)
    usb_device_descendants = _descendants(usb_device)
    descriptor_property_inventory = {
        "io_usb_plane": _descriptor_property_inventory(usb_device_descendants),
        "io_service_device_tree": _descriptor_property_inventory(device_descendants),
    }
    interface_nodes = [
        node for node in device_descendants
        if node.get("IOObjectClass") == "IOUSBHostInterface"
    ]
    interfaces = sorted(
        (_interface_summary(node) for node in interface_nodes),
        key=lambda item: (item["interface"] is None, item["interface"] or -1,
                          item["alternate_setting"] or -1),
    )
    interface_configuration_values = [
        item["configuration_value"] for item in interfaces
    ]
    if (interfaces and active_configuration is not None
            and all(value == active_configuration
                    for value in interface_configuration_values)):
        interface_configuration_membership = (
            "all_interface_configuration_values_match_active")
    elif (interfaces and active_configuration is not None and all(value is not None
                             for value in interface_configuration_values)):
        interface_configuration_membership = (
            "interface_configuration_values_do_not_all_match_active")
    else:
        interface_configuration_membership = "unknown"

    ncm_nodes = [
        node for node, _ in service_records
        if node.get("IOObjectClass") == NCM_CLASS
        and _ancestor(node, service_parents,
                      lambda parent: parent is service_device) is not None
    ]
    ncm_ids = {id(node) for node in ncm_nodes}
    ethernet_nodes: list[dict[str, Any]] = []
    for node, _ in service_records:
        if node.get("IOObjectClass") != NETWORK_INTERFACE_CLASS:
            continue
        node_chain = []
        current: dict[str, Any] | None = node
        for _ in range(100):
            if current is None:
                break
            node_chain.append(current)
            current = service_parents.get(id(current))
        related = any(id(ancestor) in ncm_ids for ancestor in node_chain)
        if not related:
            related = any(
                _ancestor(ncm, service_parents,
                          lambda parent: parent is node) is not None
                for ncm in ncm_nodes
            )
        if related:
            ethernet_nodes.append(node)

    # The NCM driver is attached below the USB data-interface node. Keep live
    # IORegistry/link observations separate from the retained Windows config-5
    # CDC Union mapping; this Mac collector does not read Union descriptors.
    ethernet_by_ncm: dict[int, list[dict[str, Any]]] = {id(node): [] for node in ncm_nodes}
    for ethernet in ethernet_nodes:
        ethernet_chain = []
        current: dict[str, Any] | None = ethernet
        for _ in range(100):
            if current is None:
                break
            ethernet_chain.append(current)
            current = service_parents.get(id(current))
        for ncm in ncm_nodes:
            ncm_chain = []
            current = ncm
            for _ in range(100):
                if current is None:
                    break
                ncm_chain.append(current)
                current = service_parents.get(id(current))
            if any(item is ncm for item in ethernet_chain) or any(
                item is ethernet for item in ncm_chain
            ):
                ethernet_by_ncm[id(ncm)].append(ethernet)

    links = []
    for ncm in ncm_nodes:
        data_interface = _ancestor(
            ncm, service_parents,
            lambda node: node.get("IOObjectClass") == "IOUSBHostInterface",
        )
        interface_match_count = sum(
            node is data_interface for node in interface_nodes
        ) if data_interface is not None else 0
        interface_summary = (
            _interface_summary(data_interface)
            if data_interface is not None and interface_match_count == 1 else None
        )
        interface_join_status = (
            "unique_same_tree_object" if interface_match_count == 1 else
            "ambiguous_same_tree_object" if interface_match_count > 1 else
            "no_matching_interface_in_selected_device_tree"
        )
        interface_summary_status = (
            "complete" if interface_summary is not None and all(
                interface_summary[key] is not None for key in (
                    "interface", "class", "alternate_setting", "endpoint_count",
                    "configuration_value",
                )
            ) else "partial" if interface_summary is not None else "unavailable"
        )
        data_number = _property_int(
            data_interface or {}, "bInterfaceNumber", "USB Interface Number"
        )
        data_configuration = (
            interface_summary.get("configuration_value")
            if interface_summary is not None else None
        )
        control_shape_candidates = sorted({
            item["interface"] for item in interfaces
            if item["interface"] is not None
            and item["class"] == "02/0d/00"
            and data_configuration is not None
            and item["configuration_value"] == data_configuration
        })[:255]
        candidate_relation = (
            "same_device_tree_and_configuration_only"
            if interface_summary is not None and data_configuration is not None
            else "unavailable"
        )
        ethernet_object_count = len(ethernet_by_ncm[id(ncm)])
        ethernet_join_status = (
            "unique_same_tree_object" if ethernet_object_count == 1 else
            "ambiguous_same_tree_objects" if ethernet_object_count > 1 else
            "none_found"
        )
        data_class = interface_summary.get("class") if interface_summary else None
        data_role = (
            "ncm_data_class_shape" if data_class == "0a/00/01" else
            "other_or_unknown"
        )
        reported_configuration_matches_active = (
            data_configuration == active_configuration
            if data_configuration is not None and active_configuration is not None
            else None
        )
        names: list[str] = []
        for ethernet in ethernet_by_ncm[id(ncm)]:
            for key, value in ethernet.items():
                if key.lower() == "bsd name" and isinstance(value, str) and value not in names:
                    names.append(value)
        adds = Counter()
        browse_statuses = []
        browse_status_by_service: dict[str, str] = {}
        browse_diagnostics_by_service: dict[str, dict[str, int | bool]] = {}
        states = []
        for name in names:
            states.append(_ifconfig_summary(name))
            for label, service_type in SERVICES.items():
                try:
                    count, browse_status, browse_diagnostics = _browse_add_count(
                        name, service_type)
                    adds[label] += count
                    browse_statuses.append(browse_status)
                    browse_status_by_service[label] = browse_status
                    browse_diagnostics_by_service[label] = browse_diagnostics
                except Exception:
                    browse_statuses.append("error")
                    browse_status_by_service[label] = "error"
        state = {
            "up": _all_observations([item["up"] for item in states]),
            "running": _all_observations([item["running"] for item in states]),
            "link_local_ipv6": _all_observations(
                [item["link_local_ipv6"] for item in states]),
            "ipv4_present": _any_observations(
                [item["ipv4_present"] for item in states]),
            "ifconfig_status": ("complete" if states and all(
                item["read_status"] == "complete" for item in states
            ) else "partial" if states else "unavailable"),
        }
        browse_status = (
            "bounded_window_elapsed" if browse_statuses and all(
                item == "window_elapsed" for item in browse_statuses
            ) else "partial" if browse_statuses else "unavailable"
        )
        links.append({
            "ncm_data_link_ordinal": None,
            "ncm_data_interface": data_number,
            "ncm_data_interface_role": data_role,
            "same_configuration_control_shape_candidates": control_shape_candidates,
            "control_candidates_relation": candidate_relation,
            "cdc_union_pairing": "unknown",
            "reported_configuration_matches_active_value": (
                reported_configuration_matches_active),
            "ncm_interface_join_status": interface_join_status,
            "ncm_interface_summary_status": interface_summary_status,
            "ncm_interface_shape": interface_summary,
            "ethernet_same_tree_object_count": ethernet_object_count,
            "ethernet_join_status": ethernet_join_status,
            "network_interface_count": len(names),
            **state,
            "browse_status": browse_status,
            "browse_status_by_service": browse_status_by_service,
            "browse_diagnostics_by_service": browse_diagnostics_by_service,
            "bonjour_add_events": dict(adds),
        })
    links.sort(key=lambda item: (
        item["ncm_data_interface"] is None,
        item["ncm_data_interface"] if item["ncm_data_interface"] is not None else -1,
        json.dumps(item, sort_keys=True, separators=(",", ":")),
    ))
    for ordinal, item in enumerate(links, start=1):
        item["ncm_data_link_ordinal"] = ordinal

    interface_fields_complete = bool(interfaces) and all(
        item["interface"] is not None and item["class"] is not None
        and item["alternate_setting"] is not None
        and item["endpoint_count"] is not None
        and item["configuration_value"] is not None
        for item in interfaces
    )
    required_properties_complete = (
        configuration_count is not None and active_configuration is not None
    )
    links_complete = all(
        item["ncm_data_interface"] is not None
        and item["ifconfig_status"] == "complete"
        and item["browse_status"] == "bounded_window_elapsed"
        for item in links
    )
    data_interface_numbers_complete = bool(ncm_nodes) and all(
        item["ncm_data_interface"] is not None for item in links
    )
    ncm_interface_context_complete = bool(ncm_nodes) and all(
        item["ncm_interface_join_status"] == "unique_same_tree_object"
        and item["ncm_interface_summary_status"] == "complete"
        for item in links
    )
    snapshot_complete = (
        required_properties_complete and interface_fields_complete and links_complete
        and (not ncm_nodes or ncm_interface_context_complete)
    )
    status = "complete" if snapshot_complete else "partial"
    return {
        "capture": _capture_metadata(status, len(usb_devices), attachment_window,
                                     configuration_count, active_configuration,
                                      len(service_devices), source_query_intervals),
        "status": status,
        "field_availability": {
            "configuration_properties": "complete" if required_properties_complete else "partial",
            "interface_summaries": "complete" if interface_fields_complete else "partial",
            "descriptor_property_inventory": "complete",
            "ncm_data_nodes": "present" if ncm_nodes else "none_found",
            "ncm_data_interface_numbers": (
                "none_found" if not ncm_nodes else
                "complete" if data_interface_numbers_complete else "partial"),
            "ncm_interface_context": (
                "none_found" if not ncm_nodes else
                "complete" if ncm_interface_context_complete else "partial"),
            "link_observations": ("none_found" if links_complete and not links
                                  else "complete" if links_complete else "partial"),
        },
        "field_sources": {
            "capture.target_count": "macos_ioregistry_io_usb_plane",
            "capture.service_tree_target_count": "macos_ioregistry_io_service_plane",
            "configuration_count": "macos_ioregistry",
            "active_configuration": "macos_ioregistry",
            "interface_scope": "macos_ioregistry",
            "interfaces": "macos_ioregistry",
            "interface_configuration_membership": (
                "macos_ioregistry_interface_configuration_values"),
            "descriptor_property_inventory": (
                "macos_ioregistry_property_names_and_value_types"),
            "ipad_ncm_data_nodes": "macos_ioregistry",
            "ipad_ncm_network_links.ncm_data_interface": "macos_ioregistry",
            "ipad_ncm_network_links.ncm_interface_join_status": (
                "macos_ioregistry_same_tree_object_identity"),
            "ipad_ncm_network_links.ncm_interface_summary_status": "macos_ioregistry",
            "ipad_ncm_network_links.ncm_interface_shape": "macos_ioregistry",
            "ipad_ncm_network_links.ncm_data_link_ordinal": (
                "macos_ioregistry_sorted_data_link_order"),
            "ipad_ncm_network_links.ncm_data_interface_role": (
                "inference_interface_class_shape_only"),
            "ipad_ncm_network_links.same_configuration_control_shape_candidates": (
                "macos_ioregistry_interface_class_and_configuration_shape_only"),
            "ipad_ncm_network_links.control_candidates_relation": (
                "macos_ioregistry_same_tree_candidate_relation"),
            "ipad_ncm_network_links.cdc_union_pairing": "unknown_not_read",
            "ipad_ncm_network_links.reported_configuration_matches_active_value": (
                "macos_ioregistry_interface_configuration_values"),
            "ipad_ncm_network_links.ethernet_same_tree_object_count": (
                "macos_ioregistry_same_tree_object_identity"),
            "ipad_ncm_network_links.ethernet_join_status": (
                "macos_ioregistry_same_tree_object_identity"),
            "ipad_ncm_network_links.network_interface_count": "macos_ioregistry",
            "ipad_ncm_network_links.state": "macos_ifconfig",
            "ipad_ncm_network_links.ifconfig_status": "macos_ifconfig",
            "ipad_ncm_network_links.bonjour_add_events": "macos_dns_sd",
            "ipad_ncm_network_links.browse_status": "macos_dns_sd",
        },
        "configuration_count": configuration_count,
        "active_configuration": active_configuration,
        "usb_plane_service_key_comparison": target_join,
        "interface_scope": "matched_device_service_tree",
        "interface_configuration_membership": interface_configuration_membership,
        # IORegistry configuration-value equality is not a descriptor-tree
        # membership proof. Keep that unknown explicit in every successful
        # summary so consumers cannot mistake the comparison above for one.
        "interface_configuration_descriptor_membership": "unknown",
        "descriptor_property_inventory": descriptor_property_inventory,
        "interfaces": interfaces,
        "ipad_ncm_data_nodes": len(ncm_nodes),
        "ipad_ncm_network_links": links,
    }


def main() -> int:
    attachment_window = None
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "--attachment-window":
            candidate_window = sys.argv[2]
            if not re.fullmatch(r"mac-window-(?:0[1-9]|[1-9][0-9]{1,2})", candidate_window):
                raise ValueError("invalid_attachment_window")
            attachment_window = candidate_window
        elif len(sys.argv) != 1:
            raise ValueError("invalid_arguments")
        result = collect(attachment_window)
    except Exception:
        # Never expose raw subprocess errors, paths, registry values, or data.
        result = {
            "capture": _capture_metadata("read_error", None, attachment_window),
            "status": "query_failed",
            "details_emitted": False,
        }
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0 if result.get("status") == "complete" else 1


if __name__ == "__main__":
    sys.exit(main())
