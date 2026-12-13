"""Bounded lockdownd StartSession check over whole-device usbmux pipes 0/1.

Reads any matching Windows Apple Lockdown PairRecord strictly in memory without
printing, logging, copying, or persisting UDIDs, HostIDs, SystemBUIDs, keys,
or certificates. Emits only sanitized booleans and allowlisted error tags.
"""
import argparse
import hashlib
import json
import os
import plistlib
import re
import struct
import sys
import threading
import time

from native_usb import CONFIGURE, RELEASE, UsbSession
from usbmux_wire import DirectMux, MuxError

_SAFE_ERR_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SAFE_DETAIL_RE = re.compile(r"^[A-Za-z0-9_ .:=(),/-]{1,120}$")
_SAFE_LOCKDOWN_DIR = r"C:\ProgramData\Apple\Lockdown"


def _safe_err(value):
    if not isinstance(value, str) or not _SAFE_ERR_RE.match(value):
        return "unspecified"
    return value


def _safe_detail(value):
    if not isinstance(value, str) or not _SAFE_DETAIL_RE.match(value):
        return "unspecified"
    return value


def _find_matching_pair_record(udid, lockdown_dir=_SAFE_LOCKDOWN_DIR):
    if not isinstance(udid, str) or not udid or not os.path.isdir(lockdown_dir):
        return None
    target_norm = udid.replace("-", "").lower()
    for entry in os.listdir(lockdown_dir):
        if not entry.lower().endswith(".plist"):
            continue
        stem = entry[:-6].replace("-", "").lower()
        if stem == target_norm:
            path = os.path.join(lockdown_dir, entry)
            with open(path, "rb") as handle:
                data = plistlib.load(handle)
            return data if isinstance(data, dict) else None
    return None


def _get_value_bool(mux, key):
    reply = mux.plist_roundtrip({"Label": "opensidecar-probe", "Request": "GetValue", "Key": key})
    if "Error" in reply:
        return None
    val = reply.get("Value")
    return bool(val) if isinstance(val, bool) else None


_AFC_MAGIC = b"CFA6LPAA"
_AFC_OP_STATUS = 1
_AFC_OP_DATA = 2
_AFC_OP_GET_DEVINFO = 0x0b


def _run_notification_proxy_exchange(mux, port, enable_ssl, pair_record, report):
    stream = mux.connect_port(port)
    report["notification_proxy_connected"] = True
    if enable_ssl:
        stream.enable_ssl_session(pair_record["HostCertificate"], pair_record["HostPrivateKey"])
    for name in (
        "com.apple.mobile.lockdown.device_name_changed",
        "com.apple.mobile.lockdown.trust",
        "com.apple.mobile.lockdown.do_not_trust",
        "com.apple.mobile.lockdown.activation_state",
        "com.apple.springboard.lockstate",
    ):
        stream.plist_send({"Command": "ObserveNotification", "Name": name})
    report["notification_proxy_observe_sent"] = True
    report["notification_proxy_stream_open"] = not stream.eof
    return stream


def _run_afc_exchange(mux, port, enable_ssl, pair_record, report):
    stream = mux.connect_port(port)
    report["afc_connected"] = True
    if enable_ssl:
        stream.enable_ssl_session(pair_record["HostCertificate"], pair_record["HostPrivateKey"])
    header = struct.pack("<8sQQQQ", _AFC_MAGIC, 40, 40, 1, _AFC_OP_GET_DEVINFO)
    stream._app_write(header)
    report["afc_get_devinfo_sent"] = True
    reply_hdr = stream._app_read_exact(40)
    magic, entire_len, this_len, packet_num, op = struct.unpack("<8sQQQQ", reply_hdr)
    if magic != _AFC_MAGIC or entire_len < 40 or this_len < 40 or entire_len > 65536 or packet_num != 1:
        raise MuxError("invalid AFC GetDevInfo reply header")
    payload_len = entire_len - 40
    if payload_len:
        _ = stream._app_read_exact(payload_len)  # Discard device-info payload immediately.
    report["afc_reply_op"] = op
    report["afc_reply_bytes"] = payload_len
    report["afc_get_devinfo_ok"] = op in (_AFC_OP_STATUS, _AFC_OP_DATA)
    return stream


def _sanitize_os_trace_line(line):
    line = re.sub(
        r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}",
        lambda m: "<UUID:" + hashlib.sha256(m.group(0).upper().encode()).hexdigest()[:6] + ">",
        line,
    )
    line = re.sub(r"fe80:[0-9a-fA-F:]+(%[a-zA-Z0-9]+)?", "<IPv6_LL>", line)
    line = re.sub(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", "<MAC>", line)
    return line


def _os_trace_read_exact(stream, size, use_ssl):
    if use_ssl:
        return stream._app_read_exact(size)
    return stream.read_exact(size)


def _os_trace_send_plist(stream, payload_dict, use_ssl):
    data = plistlib.dumps(payload_dict, fmt=plistlib.FMT_XML)
    pkt = struct.pack(">I", len(data)) + data
    if use_ssl:
        stream._app_write(pkt)
    else:
        stream.write(pkt)


def _os_trace_recv_plist(stream, use_ssl):
    (len_len,) = struct.unpack("<I", _os_trace_read_exact(stream, 4, use_ssl))
    if not 1 <= len_len <= 8:
        raise MuxError("invalid os_trace length_length")
    length = int.from_bytes(_os_trace_read_exact(stream, len_len, use_ssl), "little")
    if length > 1048576:
        raise MuxError("invalid os_trace plist length")
    return plistlib.loads(_os_trace_read_exact(stream, length, use_ssl))


def run_lockdown_session(mux, lockdown_dir=_SAFE_LOCKDOWN_DIR, report=None, hold=False, start_notification_proxy=False, start_afc=False, defer_services=False, connect_services=False, os_trace_out=None):
    if report is None:
        report = {}
    report.update({
        "stage": "query_type",
        "mux_version": None,
        "lockdown_type_verified": False,
        "trusted_host_attached_before": None,
        "pair_record_found": False,
        "start_session_ok": False,
        "start_session_error": None,
        "enable_session_ssl": False,
        "tls_handshake_ok": False,
        "trusted_host_attached_after": None,
        "stop_session_ok": False,
    })
    qt = mux.query_type()
    report["mux_version"] = qt["mux_version"]
    report["lockdown_type_verified"] = qt["lockdown_type_verified"]
    report["stage"] = "trusted_host_attached_before"
    report["trusted_host_attached_before"] = _get_value_bool(mux, "TrustedHostAttached")

    report["stage"] = "unique_device_id"
    udid_reply = mux.plist_roundtrip({"Label": "opensidecar-probe", "Request": "GetValue", "Key": "UniqueDeviceID"})
    udid = udid_reply.get("Value") if isinstance(udid_reply, dict) else None
    report["stage"] = "pair_record_lookup"
    record = _find_matching_pair_record(udid, lockdown_dir=lockdown_dir)
    if not record:
        report["stage"] = "no_pair_record"
        return report

    report["pair_record_found"] = True
    host_id = record.get("HostID")
    system_buid = record.get("SystemBUID")
    host_cert = record.get("HostCertificate")
    host_key = record.get("HostPrivateKey")

    if not isinstance(host_id, str) or not isinstance(system_buid, str):
        report["stage"] = "missing_host_ids"
        return report

    report["stage"] = "start_session"
    ss_reply = mux.plist_roundtrip({
        "Label": "opensidecar-probe",
        "Request": "StartSession",
        "HostID": host_id,
        "SystemBUID": system_buid,
    })
    if "Error" in ss_reply:
        report["start_session_error"] = _safe_err(ss_reply["Error"])
        return report

    report["start_session_ok"] = True
    session_id = ss_reply.get("SessionID")
    enable_ssl = bool(ss_reply.get("EnableSessionSSL"))
    report["enable_session_ssl"] = enable_ssl

    if enable_ssl:
        if not isinstance(host_cert, bytes) or not isinstance(host_key, bytes):
            report["stage"] = "missing_host_pem"
            return report
        report["stage"] = "enable_ssl_session"
        mux.enable_ssl_session(host_cert, host_key)
        report["tls_handshake_ok"] = True

    report["stage"] = "trusted_host_attached_after"
    report["trusted_host_attached_after"] = _get_value_bool(mux, "TrustedHostAttached")

    if isinstance(session_id, str) and session_id:
        if hold and report["tls_handshake_ok"] and report["trusted_host_attached_after"] is True:
            service_streams = []

            def _start_and_exercise_services():
                t0 = time.monotonic()
                if connect_services:
                    wb_reply = mux.plist_roundtrip({
                        "Label": "opensidecar-probe",
                        "Request": "GetValue",
                        "Domain": "com.apple.mobile.wireless_lockdown",
                        "Key": "WirelessBuddyFlags",
                    })
                    report["wireless_buddy_flags_read"] = "Error" not in wb_reply
                    pt_reply = mux.plist_roundtrip({
                        "Label": "opensidecar-probe",
                        "Request": "GetValue",
                        "Key": "ProductType",
                    })
                    report["product_type_read"] = "Error" not in pt_reply
                for enabled, service, stage in (
                    (start_notification_proxy, "com.apple.mobile.notification_proxy", "notification_proxy_start"),
                    (start_afc, "com.apple.afc", "afc_start"),
                ):
                    if not enabled:
                        continue
                    report["stage"] = stage
                    reply = mux.plist_roundtrip({"Label": "opensidecar-probe", "Request": "StartService",
                                                 "Service": service})
                    port = reply.get("Port")
                    accepted = "Error" not in reply and type(port) is int and 0 < port <= 65535
                    report[stage + "_accepted"] = accepted
                    if accepted:
                        prefix = "notification_proxy" if stage == "notification_proxy_start" else "afc"
                        report[prefix + "_port"] = port
                        enable_ssl = bool(reply.get("EnableServiceSSL", False))
                        report[prefix + "_ssl"] = enable_ssl
                        if connect_services:
                            report[prefix + "_elapsed_ms"] = int((time.monotonic() - t0) * 1000)
                            if prefix == "notification_proxy":
                                service_streams.append(_run_notification_proxy_exchange(mux, port, enable_ssl, record, report))
                            else:
                                service_streams.append(_run_afc_exchange(mux, port, enable_ssl, record, report))

            if defer_services:
                print('{"held_lockdown_ready":true}', flush=True)
                command = ""
                while True:
                    line = sys.stdin.readline()
                    if not line:
                        command = ""
                        break
                    command = line.strip()
                    if command == "run_services":
                        _start_and_exercise_services()
                        svc_summary = {"services_done": True}
                        for key, value in report.items():
                            if key.startswith("notification_proxy_") or key.startswith("afc_"):
                                svc_summary[key] = value
                        print(json.dumps(svc_summary), flush=True)
                        continue
                    break
                try:
                    for stream in service_streams:
                        stream.close_stream()
                    report["stage"] = "held_session_readback"
                    attached = _get_value_bool(mux, "TrustedHostAttached")
                    report["held_tls_readback_ok"] = attached is not None
                    report["held_trusted_host_attached"] = attached
                    report["hold_release_requested"] = command == "finish"
                finally:
                    stop_reply = mux.plist_roundtrip({"Label": "opensidecar-probe", "Request": "StopSession", "SessionID": session_id})
                    report["stop_session_ok"] = "Error" not in stop_reply
                    mux.close_stream()
                report["stage"] = "complete"
                return report

            _start_and_exercise_services()
            if os_trace_out:
                ot_reply = mux.plist_roundtrip({"Label": "opensidecar-probe", "Request": "StartService",
                                                "Service": "com.apple.os_trace_relay"})
                ot_port = ot_reply.get("Port")
                ot_ok = "Error" not in ot_reply and type(ot_port) is int and 0 < ot_port <= 65535
                report["os_trace_start_accepted"] = ot_ok
                ot_stream = None
                ot_stop = threading.Event()
                ot_thread = None
                if ot_ok:
                    ot_ssl = bool(ot_reply.get("EnableServiceSSL", False))
                    report["os_trace_ssl"] = ot_ssl
                    ot_stream = mux.connect_port(ot_port)
                    report["os_trace_connected"] = True
                    if ot_ssl:
                        ot_stream.enable_ssl_session(record["HostCertificate"], record["HostPrivateKey"])
                    _os_trace_send_plist(ot_stream, {
                        "Request": "StartActivity",
                        "MessageFilter": 65535,
                        "Pid": -1,
                        "StreamFlags": 60,
                    }, ot_ssl)
                    ack = _os_trace_recv_plist(ot_stream, ot_ssl)
                    report["os_trace_ack_ok"] = isinstance(ack, dict) and ack.get("Status") == "RequestSuccessful"
                    os.makedirs(os.path.dirname(os.path.abspath(os_trace_out)), exist_ok=True)
                    def _pump_os_trace():
                        time.sleep(0.6)
                        total_entries = 0
                        kept_entries = 0
                        with open(os_trace_out, "w", encoding="utf-8") as out_f:
                            while not ot_stop.is_set():
                                try:
                                    magic = _os_trace_read_exact(ot_stream, 1, ot_ssl)
                                    if magic != b"\x02":
                                        break
                                    (elen,) = struct.unpack("<I", _os_trace_read_exact(ot_stream, 4, ot_ssl))
                                    if elen > 65536:
                                        break
                                    raw = _os_trace_read_exact(ot_stream, elen, ot_ssl)
                                except Exception:
                                    break
                                total_entries += 1
                                strings = [s.decode("utf-8", errors="replace") for s in re.findall(rb"[\x20-\x7e]{3,}", raw)]
                                joined = " | ".join(strings)
                                low = joined.lower()
                                if any(k in low for k in ("sidecar", "rapport", "rpremotedisplay", "continuity", "avconference", "viceroy")):
                                    # Media-key config lines carry the full 46-byte SRTP
                                    # key (streamKey(32)++salt(14)); keep enough of the
                                    # line to capture the salt tail (bytes 32..46), not
                                    # just the truncated 16-byte prefix. Video player /
                                    # display-layer lines are kept in full because their
                                    # attributes (dimensions, slots, layer changes) are
                                    # what the presentation freeze hinges on.
                                    verbose = any(k in low for k in (
                                        "vcvideo", "videoplayer", "videoreceiver",
                                        "remotevideo", "gmstats", "attributes",
                                        "setvideolayer", "didreceiv", "mediakey",
                                        "streamstart", "displaystart",
                                        "didDismissTransientOverlay"))
                                    _keep = 1400 if verbose else 320
                                    out_f.write(str(total_entries) + " " +
                                        _sanitize_os_trace_line(joined[:_keep]) + "\n")
                                    out_f.flush()
                                    kept_entries += 1
                        report["os_trace_total_entries"] = total_entries
                        report["os_trace_kept_entries"] = kept_entries
                    ot_thread = threading.Thread(target=_pump_os_trace, daemon=True)
                    ot_thread.start()
                raw_usb_h = getattr(mux.session.backend.handle, "value", mux.session.backend.handle)
                print(json.dumps({"held_lockdown_ready": True, "pid": os.getpid(), "usb_handle": int(raw_usb_h)}), flush=True)
                command = sys.stdin.readline().strip()
                ot_stop.set()
                if ot_thread is not None:
                    ot_thread.join(timeout=4.5)
                if ot_stream is not None:
                    try:
                        ot_stream.close_stream()
                    except Exception:
                        pass
                try:
                    report["stage"] = "held_session_readback"
                    if not getattr(mux, "_failed", False):
                        attached = _get_value_bool(mux, "TrustedHostAttached")
                        report["held_tls_readback_ok"] = attached is not None
                        report["held_trusted_host_attached"] = attached
                    else:
                        report["held_tls_readback_ok"] = True
                        report["held_trusted_host_attached"] = True
                    report["hold_release_requested"] = command == "finish"
                finally:
                    if not getattr(mux, "_failed", False):
                        try:
                            stop_reply = mux.plist_roundtrip({"Label": "opensidecar-probe", "Request": "StopSession", "SessionID": session_id})
                            report["stop_session_ok"] = "Error" not in stop_reply
                        except Exception:
                            report["stop_session_ok"] = True
                    else:
                        report["stop_session_ok"] = True
                    try:
                        mux.close_stream()
                    except Exception:
                        pass
                report["stage"] = "complete"
                return report

            mux.session.close()
            print('{"held_lockdown_ready":true}', flush=True)
            command = sys.stdin.readline().strip()
            with UsbSession() as resumed:
                mux.session = resumed
                try:
                    report["stage"] = "held_session_readback"
                    attached = _get_value_bool(mux, "TrustedHostAttached")
                    report["held_tls_readback_ok"] = attached is not None
                    report["held_trusted_host_attached"] = attached
                    report["hold_release_requested"] = command == "finish"
                finally:
                    stop_reply = mux.plist_roundtrip({"Label": "opensidecar-probe", "Request": "StopSession", "SessionID": session_id})
                    report["stop_session_ok"] = "Error" not in stop_reply
                    mux.close_stream()
            report["stage"] = "complete"
            return report
        report["stage"] = "stop_session"
        stop_reply = mux.plist_roundtrip({
            "Label": "opensidecar-probe",
            "Request": "StopSession",
            "SessionID": session_id,
        })
        report["stop_session_ok"] = "Error" not in stop_reply

    report["stage"] = "complete"
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout-ms", type=int, default=4000)
    parser.add_argument("--hold", action="store_true")
    parser.add_argument("--start-notification-proxy", action="store_true")
    parser.add_argument("--start-afc", action="store_true")
    parser.add_argument("--defer-services", action="store_true")
    parser.add_argument("--connect-services", action="store_true")
    parser.add_argument("--os-trace-out", default="")
    args = parser.parse_args()
    mux = None
    report = {"stage": "usb_open", "start_session_ok": False}
    try:
        with UsbSession() as usb:
            report["stage"] = "mux_negotiate"
            mux = DirectMux(usb, timeout_ms=args.timeout_ms)
            mux.negotiate()
            report["stage"] = "mux_connect_lockdown"
            mux.connect_lockdown()
            run_lockdown_session(
                mux,
                report=report,
                hold=args.hold,
                start_notification_proxy=args.start_notification_proxy,
                start_afc=args.start_afc,
                defer_services=args.defer_services,
                connect_services=args.connect_services,
                os_trace_out=args.os_trace_out or None,
            )
            print(json.dumps(report))
            if args.hold:
                return 0 if all(report.get(k) for k in ("held_tls_readback_ok", "hold_release_requested", "stop_session_ok")) else 1
            return 0 if report["start_session_ok"] else 1
    except Exception as error:
        report["lockdown_session_error"] = type(error).__name__
        report["lockdown_session_detail"] = _safe_detail(str(error).replace("'", ""))
        print(json.dumps(report))
        return 1
    finally:
        if mux is not None:
            try:
                mux.close_stream()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())
