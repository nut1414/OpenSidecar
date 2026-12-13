"""Summarize bounded per-interface counters for iPad NCM links on macOS.

Run during a user-operated Sidecar attempt. This reads IORegistry once and
samples `netstat -ibn -I <interface>` for the associated Ethernet interfaces.
Interface names and raw command output remain in memory. It emits only the
USB data-interface number, link ordinal, sample timing/status, and counter
deltas. It does not inspect sockets, process IDs, addresses, packet contents,
unified logs, Bonjour services, or USB descriptors, and it does not start or
stop Sidecar or issue USB requests.

Counter deltas are link-level activity only. They cannot identify Sidecar,
distinguish unrelated traffic, or prove a peer, route, admission, or media.
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import selectors
import subprocess
import sys
import time
from datetime import datetime
from typing import Any


VID = 0x05AC
PID = 0x12AB
NCM_CLASS = "AppleUSBNCMData"
NETWORK_INTERFACE_CLASS = "IOEthernetInterface"
USB_DEVICE_CLASS = "IOUSBHostDevice"
MAX_LINKS = 4
MAX_COMMAND_OUTPUT = 64 * 1024
MAX_IOREG_OUTPUT = 32 * 1024 * 1024


def _run_bounded(argv: list[str], timeout_seconds: float,
                 maximum_output_bytes: int) -> tuple[int, bytes]:
    process = subprocess.Popen(argv, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL)
    if process.stdout is None:
        process.kill()
        process.wait()
        raise ValueError("command_stdout_unavailable")
    output = bytearray()
    deadline = time.monotonic() + timeout_seconds
    try:
        os.set_blocking(process.stdout.fileno(), False)
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("command_timeout")
                events = selector.select(remaining)
                if not events:
                    raise TimeoutError("command_timeout")
                for key, _ in events:
                    chunk = os.read(key.fileobj.fileno(), min(
                        8192, maximum_output_bytes + 1 - len(output)
                    ))
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    output.extend(chunk)
                    if len(output) > maximum_output_bytes:
                        raise ValueError("command_output_limit_exceeded")
        returncode = process.wait(timeout=max(0.0, deadline - time.monotonic()))
        return returncode, bytes(output)
    except BaseException:
        if process.poll() is None:
            process.kill()
        process.wait()
        raise
    finally:
        process.stdout.close()


def _ioreg_service_records():
    returncode, output = _run_bounded(
        ["/usr/sbin/ioreg", "-a", "-p", "IOService", "-l"],
        20, MAX_IOREG_OUTPUT,
    )
    if returncode:
        raise ValueError("ioreg_query_failed")
    root = plistlib.loads(output)
    records = []

    def visit(node, parent=None):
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


def _property_int(node, *keys):
    for key in keys:
        value = node.get(key)
        if isinstance(value, bool):
            continue
        if isinstance(value, int):
            return value
        if isinstance(value, str):
            try:
                return int(value, 0)
            except ValueError:
                continue
        if isinstance(value, (bytes, bytearray)) and 1 <= len(value) <= 8:
            return int.from_bytes(value, "little")
    return None


def _is_ipad_device(node):
    if node.get("IOObjectClass") != USB_DEVICE_CLASS:
        return False
    ipad_name = any(
        isinstance(value, str) and "ipad" in value.lower()
        for key, value in node.items()
        if "product name" in key.lower()
    )
    return (ipad_name and _property_int(node, "idVendor", "IOVendor") == VID
            and _property_int(node, "idProduct") == PID)


def _ancestor(node, parents, predicate):
    current = node
    for _ in range(100):
        if current is None:
            return None
        if predicate(current):
            return current
        current = parents.get(id(current))
    return None


def _related_ethernet_nodes(records, service_device, service_parents,
                            ncm_nodes):
    ncm_ids = {id(node) for node in ncm_nodes}
    ethernet_nodes = []
    for node, _ in records:
        if node.get("IOObjectClass") != NETWORK_INTERFACE_CLASS:
            continue
        chain = []
        current = node
        for _ in range(100):
            if current is None:
                break
            chain.append(current)
            current = service_parents.get(id(current))
        related = any(id(item) in ncm_ids for item in chain)
        if not related:
            related = any(
                _ancestor(ncm, service_parents,
                    lambda parent: parent is node) is not None
                for ncm in ncm_nodes
            )
        if related and _ancestor(node, service_parents,
                lambda parent: parent is service_device) is not None:
            ethernet_nodes.append(node)
    return ethernet_nodes


def _ncm_links():
    records = _ioreg_service_records()
    parents = {id(node): parent for node, parent in records}
    devices = [node for node, _ in records if _is_ipad_device(node)]
    if len(devices) != 1:
        raise ValueError("unique_ipad_service_tree_required")
    device = devices[0]
    ncm_nodes = [
        node for node, _ in records
        if node.get("IOObjectClass") == NCM_CLASS
        and _ancestor(node, parents,
            lambda parent: parent is device) is not None
    ]
    if not ncm_nodes:
        raise ValueError("ipad_ncm_links_not_found")

    ethernet_nodes = _related_ethernet_nodes(records, device, parents, ncm_nodes)
    ethernet_by_ncm: dict[int, list[dict[str, Any]]] = {
        id(node): [] for node in ncm_nodes
    }
    for ethernet in ethernet_nodes:
        ethernet_chain = []
        current: dict[str, Any] | None = ethernet
        for _ in range(100):
            if current is None:
                break
            ethernet_chain.append(current)
            current = parents.get(id(current))
        for ncm in ncm_nodes:
            ncm_chain = []
            current = ncm
            for _ in range(100):
                if current is None:
                    break
                ncm_chain.append(current)
                current = parents.get(id(current))
            if (any(item is ncm for item in ethernet_chain) or
                    any(item is ethernet for item in ncm_chain)):
                ethernet_by_ncm[id(ncm)].append(ethernet)

    links = []
    for ncm in ncm_nodes:
        interface = _ancestor(
            ncm, parents,
            lambda item: item.get("IOObjectClass") == "IOUSBHostInterface",
        )
        interface_number = _property_int(
            interface or {}, "bInterfaceNumber", "USB Interface Number"
        )
        names = set()
        for ethernet in ethernet_by_ncm[id(ncm)]:
            for key, value in ethernet.items():
                if key.lower() == "bsd name" and isinstance(value, str):
                    names.add(value)
        links.append((interface_number, sorted(names)))
    links.sort(key=lambda item: (
        item[0] is None, item[0] if item[0] is not None else -1
    ))
    if any(number is None for number, _ in links):
        raise ValueError("ncm_interface_number_incomplete")
    if len({number for number, _ in links}) != len(links):
        raise ValueError("ncm_interface_number_ambiguous")
    return links


def _read_counters(interface_name: str) -> dict[str, int]:
    returncode, output = _run_bounded(
        ["/usr/sbin/netstat", "-ibn", "-I", interface_name],
        5, MAX_COMMAND_OUTPUT,
    )
    if returncode:
        raise ValueError("netstat_query_failed")
    text = output.decode("utf-8", "replace")
    lines = [line.split() for line in text.splitlines() if line.strip()]
    header = next((fields for fields in lines
                   if {"name", "ipkts", "ierrs", "ibytes", "opkts", "oerrs", "obytes"}
                   <= {field.lower() for field in fields}), None)
    if header is None:
        raise ValueError("netstat_counters_unavailable")
    indexes = {field.lower(): index for index, field in enumerate(header)}
    columns = ("ipkts", "ierrs", "ibytes", "opkts", "oerrs", "obytes")
    rows = []
    for fields in lines:
        if len(fields) < len(header) or fields[0] != interface_name:
            continue
        network = fields[indexes.get("network", -1)] if "network" in indexes else ""
        if not network.startswith("<Link#"):
            continue
        try:
            rows.append({name: int(fields[indexes[name]]) for name in columns})
        except (ValueError, IndexError):
            continue
    if len(rows) != 1:
        raise ValueError("netstat_link_counter_row_unavailable_or_ambiguous")
    return rows[0]


def _delta(start: dict[str, int], end: dict[str, int], field: str) -> int | None:
    value = end[field] - start[field]
    return value if value >= 0 else None


def collect(duration_seconds: int, interval_seconds: int,
            attachment_window: str | None) -> dict[str, Any]:
    started = datetime.now().astimezone()
    started_mono = time.monotonic()
    links = _ncm_links()
    if len(links) > MAX_LINKS:
        raise ValueError("ncm_link_count_limit_exceeded")
    names = [name for _, link_names in links for name in link_names]
    if any(len(link_names) != 1 for _, link_names in links):
        raise ValueError("one_network_interface_per_ncm_link_required")
    if len(set(names)) != len(names):
        raise ValueError("ncm_network_interface_mapping_ambiguous")

    baseline = []
    baseline_at = []
    baseline_mono = []
    for name in names:
        baseline.append(_read_counters(name))
        baseline_at.append(datetime.now().astimezone())
        baseline_mono.append(time.monotonic())
    deadline = time.monotonic() + duration_seconds
    sample_round_count = 1
    latest = [dict(item) for item in baseline]
    latest_at = baseline_at[:]
    latest_mono = baseline_mono[:]
    while time.monotonic() < deadline:
        time.sleep(min(interval_seconds, max(0.0, deadline - time.monotonic())))
        if time.monotonic() >= deadline:
            break
        for index, name in enumerate(names):
            latest[index] = _read_counters(name)
            latest_at[index] = datetime.now().astimezone()
            latest_mono[index] = time.monotonic()
        sample_round_count += 1
    for index, name in enumerate(names):
        latest[index] = _read_counters(name)
        latest_at[index] = datetime.now().astimezone()
        latest_mono[index] = time.monotonic()
    sample_round_count += 1
    final_links = _ncm_links()
    final_names = [name for _, link_names in final_links for name in link_names]
    if final_links != links or final_names != names:
        raise ValueError("ncm_interface_mapping_changed_during_sample")

    ended = datetime.now().astimezone()
    link_reports = []
    offset = 0
    for ordinal, (interface_number, link_names) in enumerate(links, start=1):
        start = baseline[offset]
        end = latest[offset]
        link_started_at = baseline_at[offset]
        link_ended_at = latest_at[offset]
        link_elapsed_seconds = latest_mono[offset] - baseline_mono[offset]
        offset += len(link_names)
        deltas = {
            "input_packets_delta": _delta(start, end, "ipkts"),
            "input_bytes_delta": _delta(start, end, "ibytes"),
            "input_errors_delta": _delta(start, end, "ierrs"),
            "output_packets_delta": _delta(start, end, "opkts"),
            "output_bytes_delta": _delta(start, end, "obytes"),
            "output_errors_delta": _delta(start, end, "oerrs"),
        }
        link_reports.append({
            "link_ordinal": ordinal,
            "data_interface_number": interface_number,
            "network_interface_count": len(link_names),
            "counter_window_started_at": link_started_at.isoformat(timespec="milliseconds"),
            "counter_window_ended_at": link_ended_at.isoformat(timespec="milliseconds"),
            "counter_window_elapsed_seconds": round(link_elapsed_seconds, 3),
            "counter_sample_count": sample_round_count,
            "counter_status": ("complete" if all(value is not None for value in deltas.values())
                               else "counter_reset_or_nonmonotonic"),
            **deltas,
        })

    return {
        "status": "complete",
        "attachment_window": attachment_window,
        "started_at": started.isoformat(timespec="milliseconds"),
        "ended_at": ended.isoformat(timespec="milliseconds"),
        "requested_duration_seconds": duration_seconds,
        "actual_elapsed_seconds": round(time.monotonic() - started_mono, 3),
        "sample_interval_seconds": interval_seconds,
        "sample_round_count": sample_round_count,
        "source": "macOS_netstat_interface_counters",
        "link_observations": link_reports,
        "sidecar_traffic_proven": False,
        "interface_mapping_revalidated": True,
        "physical_identity_continuity_proven": False,
        "interpretation": "link_counter_deltas_only_background_traffic_possible",
        "device_identifiers_recorded": False,
        "interface_names_recorded": False,
        "addresses_recorded": False,
        "socket_or_process_data_collected": False,
        "packet_payloads_collected": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--duration-seconds", type=int, default=30)
    parser.add_argument("--interval-seconds", type=int, default=2)
    parser.add_argument("--attachment-window")
    args = parser.parse_args()
    if not 10 <= args.duration_seconds <= 300:
        parser.error("duration must be between 10 and 300 seconds")
    if not 1 <= args.interval_seconds <= 10:
        parser.error("interval must be between 1 and 10 seconds")
    if (args.attachment_window is not None and
            not re.fullmatch(r"mac-window-(?:0[1-9]|[1-9][0-9]{1,2})",
                             args.attachment_window)):
        parser.error("invalid attachment window")
    try:
        result = collect(args.duration_seconds, args.interval_seconds,
                         args.attachment_window)
    except Exception:
        result = {
            "status": "capture_unavailable",
            "details_emitted": False,
            "device_identifiers_recorded": False,
            "interface_names_recorded": False,
            "addresses_recorded": False,
            "socket_or_process_data_collected": False,
            "packet_payloads_collected": False,
        }
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0 if result.get("status") == "complete" else 1


if __name__ == "__main__":
    sys.exit(main())
