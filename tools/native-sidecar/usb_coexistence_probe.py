"""Explicit config5 preparation and concurrent usbmux/NCM diagnostic.

Requires the installed whole-device diagnostic driver and mode3 descriptors.
No mode switch, binding, pairing, native authentication or video. JSON output
omits packet payloads, addresses and exception text. All readers drain before
stream cleanup/deconfiguration; Apple driver restoration is a separate step.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import time

from link_discovery import Discovery
from native_usb import CONFIGURE, RELEASE, START2, START4, NcmLink, UsbSession
from usbmux_wire import DirectMux


def observe(link, reads, timeout_ms):
    discovery = Discovery()
    report = {"status": "inconclusive", "blocks": 0, "frames": 0,
              "ethernet_bytes": 0, "error_type": None}
    try:
        for _ in range(reads):
            for block in link.read(timeout_ms):
                report["blocks"] += 1
                for frame in block.frames:
                    report["frames"] += 1
                    report["ethernet_bytes"] += len(frame)
                    discovery.feed(frame, time.monotonic())
        if report["frames"] and not link.receiver.pending_bytes:
            report["status"] = "observed"
    except Exception as error:
        report["error_type"] = type(error).__name__
    report["partial_bytes"] = link.receiver.pending_bytes
    report["discovery"] = discovery.summary(time.monotonic())
    return report


def query(mux):
    try:
        mux.negotiate()
        mux.connect_lockdown()
        result = mux.query_type()
        return {"status": "verified", "mux_version": result["mux_version"],
                "lockdown_type_verified": result["lockdown_type_verified"]}
    except Exception as error:
        return {"status": "failed", "error_type": type(error).__name__}


def run(session, reads=4, timeout_ms=1000):
    report = {"native_session_verified": False, "video_verified": False,
              "setup": "failed", "cleanup": "not_attempted", "ncm": {}}
    mux = None
    try:
        session.control(CONFIGURE)
        session.control(START2)
        session.control(START4)
        # These constructors issue control requests. Finish both before bulk RX
        # begins: the driver vetoes normal controls while bulk I/O is pending.
        links = {str(interface): NcmLink(session, interface) for interface in (2, 4)}
        mux = DirectMux(session, timeout_ms=timeout_ms)
        report["setup"] = "prepared"
        with ThreadPoolExecutor(max_workers=3) as pool:
            pending = {key: pool.submit(observe, link, reads, timeout_ms)
                       for key, link in links.items()}
            mux_result = pool.submit(query, mux)
            report["usbmux"] = mux_result.result()
            for key, future in pending.items():
                report["ncm"][key] = future.result()
        report["coexistence_observed"] = (
            report["usbmux"]["status"] == "verified" and
            all(item["status"] == "observed" for item in report["ncm"].values()))
    except Exception as error:
        report["error_type"] = type(error).__name__
    finally:
        # Executor context waits for all tasks even when interrupted. Never
        # deconfigure pipe handles underneath a reader or close_stream write.
        if mux is not None:
            try:
                mux.close_stream()
            except Exception as error:
                report["stream_cleanup_error_type"] = type(error).__name__
        try:
            session.control(RELEASE)
            report["cleanup"] = "deconfigured"
        except Exception as error:
            report["cleanup"] = "operator_recovery_required"
            report["cleanup_error_type"] = type(error).__name__
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare", required=True, action="store_true",
                        help="Explicitly select config5 and activate both NCM functions")
    parser.add_argument("--reads", type=int, choices=range(1, 65), default=4, metavar="1..64")
    parser.add_argument("--timeout-ms", type=int, choices=range(10, 30001), default=1000, metavar="10..30000")
    args = parser.parse_args()
    try:
        with UsbSession() as session:
            report = run(session, args.reads, args.timeout_ms)
    except Exception as error:
        report = {"status": "unavailable", "error_type": type(error).__name__,
                  "native_session_verified": False, "video_verified": False}
    print(json.dumps(report, indent=2))
    return 0 if (report.get("coexistence_observed") and
                 report.get("cleanup") == "deconfigured" and
                 "stream_cleanup_error_type" not in report) else 1


if __name__ == "__main__":
    raise SystemExit(main())
