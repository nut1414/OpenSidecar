#!/usr/bin/env python3
"""Offline test for sidecar-control-events.pl direction indicators.

Runs the Perl collector with synthetic unified-log NDJSON on stdin and checks
that it emits only whitelisted metadata plus the new public-literal booleans
(clink / rdlink / srvt_is_sidecar). No Mac, network, or real log is used.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "sidecar-control-events.pl")


def run(lines):
    stdin = "".join(json.dumps(line) + "\n" for line in lines)
    proc = subprocess.run(
        ["perl", SCRIPT],
        input=stdin,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise SystemExit("perl failed: " + proc.stderr)
    out = [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]
    return out


def ev(msg, process_path="/usr/libexec/rapportd", ts="2026-11-30 00:43:30.158641+0100"):
    return {"timestamp": ts, "processImagePath": process_path, "eventMessage": msg}


def main():
    cases = [
        # 0: CLinkCnx server-side sessionStart carrying the bare sidecar service.
        ev("CLinkCnx-7: Received request _sessionStart _srvT com.apple.sidecar"),
        # 1: RDLink client streamStart, no sidecar service type.
        ev("RDLinkCnx-9: Send request _streamStart"),
        # 2: the sidecar-relay discovery literal must NOT count as the service.
        ev("CLinkCnx-1: _sessionStart com.apple.sidecar-relay._companion-link._tcp.discovery"),
        # 3: the sidecar.display variant must NOT count as the bare service.
        ev("_sessionStart com.apple.sidecar.display note", process_path="/usr/libexec/rapportd"),
        # 4: non-whitelisted process logging all three methods must be dropped.
        ev("_sessionStart _streamStart _systemInfo CLinkCnx com.apple.sidecar",
           process_path="/usr/bin/log"),
        # 5: no whitelisted method -> dropped even though it has the literals.
        ev("CLinkCnx com.apple.sidecar heartbeat"),
        # 6: SidecarDisplayAgent systemInfo, no class/service words.
        ev("Send request _systemInfo", process_path="/System/.../SidecarDisplayAgent"),
    ]
    out = run(cases)

    # Cases 4 and 5 are dropped; 0,1,2,3,6 survive -> 5 records.
    assert len(out) == 5, f"expected 5 records, got {len(out)}: {out}"

    c0, c1, c2, c3, c6 = out

    # Case 0: CLink + bare sidecar service.
    assert c0["process"] == "rapportd"
    assert c0["methods"] == ["_sessionStart"], c0
    assert c0["clink"] is True and c0["rdlink"] is False, c0
    assert c0["srvt_is_sidecar"] is True, c0
    assert "Received" in c0["verbs"] and "request" in c0["verbs"], c0
    assert c0["wire_direction_verified"] is False
    assert c0["message_body_omitted"] is True
    # No raw body / service string leaks into the record keys.
    assert set(c0.keys()) == {
        "timestamp", "process", "methods", "verbs",
        "clink", "rdlink", "srvt_is_sidecar",
        "wire_direction_verified", "message_body_omitted",
    }, c0.keys()

    # Case 1: RDLink streamStart, not sidecar.
    assert c1["clink"] is False and c1["rdlink"] is True, c1
    assert c1["srvt_is_sidecar"] is False, c1
    assert c1["methods"] == ["_streamStart"], c1

    # Case 2: sidecar-relay variant is NOT the bare service.
    assert c2["srvt_is_sidecar"] is False, c2
    assert c2["clink"] is True, c2

    # Case 3: sidecar.display variant is NOT the bare service.
    assert c3["srvt_is_sidecar"] is False, c3

    # Case 6: plain systemInfo, no class/service.
    assert c6["clink"] is False and c6["rdlink"] is False, c6
    assert c6["srvt_is_sidecar"] is False, c6
    assert c6["methods"] == ["_systemInfo"], c6

    print("sidecar-control-events direction-indicator tests passed (5 records).")


if __name__ == "__main__":
    sys.exit(main())
