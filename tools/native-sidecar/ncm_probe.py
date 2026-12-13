"""Bounded Ethernet metadata probe via the installed diagnostic driver.

Addresses are redacted unless --show-addresses is selected. No packet payloads,
pairing records or private keys are printed or saved.
--prepare explicitly selects config5/starts one NCM function, then deconfigures.
The iPad must already expose config5; no vendor mode write or driver binding.
"""
import argparse
from collections import Counter
import json
import time

from native_usb import CONFIGURE, RELEASE, START2, START4, NcmLink, UsbSession
from link_discovery import Discovery


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", type=int, choices=(2, 4), default=4)
    parser.add_argument("--prepare", action="store_true")
    parser.add_argument("--show-addresses", action="store_true", help="Include observed MAC/IP candidates in the local report")
    parser.add_argument("--reads", type=int, choices=range(1, 65), default=4, metavar="1..64")
    parser.add_argument("--timeout-ms", type=int, choices=range(10, 30001), default=1000, metavar="10..30000")
    args = parser.parse_args()
    counts = Counter()
    discovery = Discovery()
    blocks = frames = total = 0
    failed = False
    try:
        with UsbSession() as session:
            try:
                if args.prepare:
                    session.control(CONFIGURE)
                    session.control(START2 if args.interface == 2 else START4)
                link = NcmLink(session, args.interface)
                print(f"NCM{args.interface}: activated NTB{link.bits}, input cap={link.parameters.incoming.max_size}")
                for _ in range(args.reads):
                    received = link.read(args.timeout_ms)
                    blocks += len(received)
                    for block in received:
                        for frame in block.frames:
                            frames += 1
                            total += len(frame)
                            counts[f"0x{int.from_bytes(frame[12:14], 'big'):04x}"] += 1
                            discovery.feed(frame, time.monotonic())
                print(f"blocks={blocks} frames={frames} ethernet_bytes={total} partial_bytes={link.receiver.pending_bytes}")
                print(f"ether_types={dict(sorted(counts.items()))}")
                if link.receiver.pending_bytes or not frames:
                    print("INCONCLUSIVE: no complete Ethernet frames observed; this does not establish link failure.")
                    failed = True
            except Exception as error:
                print(f"INCONCLUSIVE: {error}; completed_frames={frames}. Reset transport before retrying.")
                failed = True
            finally:
                print(json.dumps(discovery.summary(time.monotonic(), include_addresses=args.show_addresses), indent=2))
                if args.prepare:
                    try:
                        session.control(RELEASE)
                    except Exception as error:
                        print(f"Deconfiguration failed: {error}; operator recovery required.")
                        failed = True
    except Exception as error:
        print(f"Probe unavailable: {error}")
        return 1
    print("Native Sidecar authentication/video were not tested.")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
