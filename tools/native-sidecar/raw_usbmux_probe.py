"""QueryType over our whole-device driver's raw usbmux pipes.

No local Apple usbmux socket, pairing, pair-record access, SSL/StartSession,
private service, native Sidecar handshake or video. --prepare explicitly selects
config5 and attempts deconfiguration afterward; it never switches USB mode.
"""
import argparse
import json

from native_usb import CONFIGURE, RELEASE, UsbSession
from usbmux_wire import DirectMux


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare", action="store_true")
    parser.add_argument("--timeout-ms", type=int, choices=range(10, 30001), default=3000, metavar="10..30000")
    args = parser.parse_args()
    failed = False
    try:
        with UsbSession() as session:
            mux = None
            try:
                if args.prepare:
                    session.control(CONFIGURE)
                mux = DirectMux(session, timeout_ms=args.timeout_ms)
                mux.negotiate()
                mux.connect_lockdown()
                print(json.dumps(mux.query_type(), indent=2))
            except Exception as error:
                print(f"Raw usbmux probe failed: {error}; native_session_verified=False")
                failed = True
            finally:
                if mux is not None:
                    try:
                        mux.close_stream()
                    except Exception as error:
                        print(f"Stream cleanup failed: {error}")
                        failed = True
                if args.prepare:
                    try:
                        session.control(RELEASE)
                    except Exception as error:
                        print(f"Deconfiguration failed: {error}; operator recovery required")
                        failed = True
    except Exception as error:
        print(f"Raw usbmux unavailable: {error}; native_session_verified=False")
        return 1
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
