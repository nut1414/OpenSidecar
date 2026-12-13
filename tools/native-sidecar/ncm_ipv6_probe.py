"""Explicit active IPv6 diagnostic on one raw NCM function.

Requires our installed whole-device driver and mode3/config5. Sends one DAD
probe, a multicast DNS query and optional neighbor/echo probe for --peer.
Does not bind drivers, switch mode, change boot policy, pair or send Sidecar.
Reports omit all payloads and exception messages. Addresses are included only
when --show-addresses is explicitly selected for local endpoint follow-up.
"""
import argparse
import json
import secrets
import threading
import time

from ipv6_link import Endpoint
from native_usb import (CONFIGURE, RELEASE, START2, START4, BulkTransferError,
                        NcmLink, UsbSession)


STATUS_IO_TIMEOUT = 0xC00000B5
USBD_STATUS_CANCELED = 0xC0010000


def _is_observation_deadline_timeout(error, read_started, read_timeout_ms, deadline, now):
    """Recognize only the expected zero-byte cancel at this bounded window's end."""
    if not isinstance(error, BulkTransferError):
        return False
    if (error.operation_status, error.usb_status, error.actual) != (
            STATUS_IO_TIMEOUT, USBD_STATUS_CANCELED, 0):
        return False
    read_deadline = read_started + read_timeout_ms / 1000
    return abs(read_deadline - deadline) <= .050 and abs(now - read_deadline) <= .250


def run(session, endpoint, *, interface=4, seconds=8, initial_delay=None, stop_when=None,
        interactive_wait=False, include_addresses=False):
    if interface not in (2, 4) or not 3 <= seconds <= (300 if interactive_wait else 30):
        raise ValueError('invalid active observation budget')
    delay = secrets.randbelow(1001) / 1000 if initial_delay is None else initial_delay
    if not 0 <= delay <= 1:
        raise ValueError('initial DAD delay must be 0..1 seconds')
    report = {'native_session_verified': False, 'cleanup': 'not_attempted',
              'setup': 'failed', 'frames': 0, 'ntbs': 0, 'writes_completed': 0}
    lock = threading.Lock()
    stop = threading.Event()
    worker = None
    try:
        session.control(CONFIGURE)
        session.control(START2 if interface == 2 else START4)
        link = NcmLink(session, interface)
        report['setup'] = 'prepared'
        deadline = time.monotonic() + seconds

        def send(frames):
            # Caller holds lock, serializing OUT sequence and endpoint state.
            for frame in frames:
                link.write([frame], timeout_ms=1000)
                report['writes_completed'] += 1
                completed = getattr(endpoint, 'frame_sent', None)
                if completed is not None:
                    completed(frame)

        def receive():
            try:
                for _ in range(256):
                    remaining = deadline - time.monotonic()
                    if stop.is_set() or remaining < .01:
                        break
                    read_timeout_ms = min(30000, max(10, int(remaining * 1000)))
                    read_started = time.monotonic()
                    try:
                        blocks = link.read(read_timeout_ms)
                    except BulkTransferError as error:
                        now = time.monotonic()
                        if _is_observation_deadline_timeout(
                                error, read_started, read_timeout_ms, deadline, now):
                            report['observation_outcome'] = 'deadline_no_stop_condition'
                            report['observation_elapsed_ms'] = round((now - (deadline - seconds)) * 1000)
                            break
                        raise
                    with lock:
                        report['ntbs'] += len(blocks)
                        for block in blocks:
                            for frame in block.frames:
                                report['frames'] += 1
                                if report['frames'] > 4096:
                                    report['frame_budget_exceeded'] = True
                                    endpoint.fail()
                                    stop.set()
                                if not stop.is_set():
                                    send(endpoint.feed(frame, time.monotonic()))
                        if endpoint.phase in ('duplicate_or_loop', 'failed') or (stop_when(endpoint) if stop_when else endpoint.echo_verified):
                            stop.set()
                else:
                    with lock:
                        report['read_budget_exceeded'] = True
                        endpoint.fail()
            except Exception as error:
                with lock:
                    report['receive_error_type'] = type(error).__name__
                    endpoint.fail()
            finally:
                stop.set()

        # Keep an IN request pending while DAD timers and queries run. Only a
        # zero-byte WDF timeout whose read deadline matches the overall bounded
        # observation is normal completion. Every other read failure is terminal;
        # never retry an ambiguous or partial transfer.
        worker = threading.Thread(target=receive, name='ncm-ipv6-rx')
        worker.start()
        if not stop.wait(delay):
            with lock:
                if not stop.is_set():
                    send([endpoint.dad_frame()])
                    endpoint.dad_sent(time.monotonic())
        while not stop.wait(.02):
            with lock:
                if time.monotonic() >= deadline:
                    stop.set()
                elif not stop.is_set():
                    send(endpoint.tick(time.monotonic()))
    except Exception as error:
        with lock:
            report['error_type'] = type(error).__name__
            endpoint.fail()
    finally:
        stop.set()
        # Do not deconfigure while a URB uses its pipe. A pending reader drains
        # at its bounded request deadline; disconnection/error also wakes it.
        if worker is not None:
            worker.join()
        report['ipv6'] = endpoint.summary(time.monotonic(), include_addresses=include_addresses)
        try:
            session.control(RELEASE)
            report['cleanup'] = 'deconfigured'
        except Exception as error:
            report['cleanup'] = 'operator_recovery_required'
            report['cleanup_error_type'] = type(error).__name__
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', action='store_true', required=True,
                        help='Select config5 and activate the selected NCM function')
    parser.add_argument('--interface', type=int, choices=(2, 4), default=4)
    parser.add_argument('--seconds', type=int, choices=range(3, 31), default=8, metavar='3..30')
    parser.add_argument('--peer', help='Previously observed unscoped link-local IPv6 address; optional echo target')
    parser.add_argument('--show-addresses', action='store_true',
                        help='Include local IPv6 and observed service addresses in the private report')
    args = parser.parse_args()
    try:
        endpoint = Endpoint(peer=args.peer)
        with UsbSession() as session:
            report = run(session, endpoint, interface=args.interface, seconds=args.seconds,
                         include_addresses=args.show_addresses)
    except Exception as error:
        report = {'status': 'unavailable', 'error_type': type(error).__name__,
                  'native_session_verified': False}
    print(json.dumps(report, indent=2))
    return 0 if (report.get('ipv6', {}).get('icmp_echo_verified') and
                 report.get('cleanup') == 'deconfigured' and
                 'error_type' not in report and 'receive_error_type' not in report and
                 'cleanup_error_type' not in report) else 1


if __name__ == '__main__':
    raise SystemExit(main())
