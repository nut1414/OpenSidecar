"""Sanitized USB DNS/socket timeline; executed after the reviewed interface mapper.

No packet file, credential access, or privileged operation. Optional Mac log
markers are sanitized in memory; raw messages are never saved or emitted.
Importing this module performs no collection.
"""
import ipaddress
import contextlib
import datetime
import io
import json
import queue
import re
import select
import socket
import struct
import subprocess
import time
import threading

SERVICES = ('_companion-link._tcp.local.', '_remoted._tcp.local.', '_rdlink._tcp.local.')


def sanitize_trigger_event(entry, label):
    """Return fixed log markers only, never log text or dictionary values.

    A marker is a log observation, not proof of a transmitted/accepted request.
    """
    if not isinstance(entry, dict):
        return None
    path, message = entry.get('processImagePath'), entry.get('eventMessage')
    if not isinstance(path, str) or not isinstance(message, str) or len(message) > 65536:
        return None
    process = path.rsplit('/', 1)[-1]
    if process not in ('rapportd', 'SidecarRelay', 'SidecarDisplayAgent'):
        return None
    tokens = ('_systemInfo', '_sessionStart', '_streamStart',
              'InitiateRemoteDisplay', 'RemoteDisplayReadiness',
              'remoteDisplayActivateSession', 'remoteDisplayStartServerSessionID',
              'relaySessionOpen', 'sessionStartWithID', '_receivedSystemInfo',
              '_clientPairVerifyStart', '_clientPairVerifyCompleted')
    markers = [token for token in tokens if re.search(
        r'(?<![A-Za-z0-9_])'+re.escape(token)+r'(?![A-Za-z0-9_])', message)]
    if re.search(r'\b(?:PairVerify|Pair-Verify)\b', message):
        markers.append('pair_verify')
    sidecar = bool(re.search(r'\bcom\.apple\.sidecar(?![-.A-Za-z0-9_])', message))
    if not markers and not sidecar:
        return None
    send = bool(re.search(r'\b(?:Send|Sending|Sent)\b', message, re.I))
    receive = bool(re.search(r'\b(?:Receive|Receiving|Received)\b', message, re.I))
    connections = sorted(set(re.findall(r'\b(?:CLinkCnx|RDLinkCnx)-[0-9]+\b', message)))
    result = {'trigger_log_observation': True, 'process': process, 'markers': markers,
            'sidecar_service_mentioned': sidecar,
            'direction_hint': 'ambiguous' if send and receive else
                              'send' if send else 'receive' if receive else 'unspecified',
            'channel_hints': [name for name in ('CLinkCnx', 'RDLinkCnx') if name in message],
            'connection_labels': [label('trigger:'+name) for name in connections[:4]],
            'wire_or_admission_proven': False}
    result['operation_hint'] = 'unregistration' if re.search(r'\bunregister(?:ing|ed)?\b', message, re.I) else (
        'registration' if re.search(r'\bregister(?:ing|ed)?\b', message, re.I) else 'unspecified')
    result['stream_types_visible'] = sorted({int(value) for value in re.findall(
        r'''["']?_streamType["']?\s*[:=]\s*["']?([123])(?![0-9A-Za-z_])''', message)})
    result['stream_fields_mentioned'] = [key for key in ('_streamType', '_streamID', '_streamKey')
                                         if re.search(r'(?<![A-Za-z0-9_])'+key+r'(?![A-Za-z0-9_])', message)]
    timestamp = entry.get('timestamp')
    if isinstance(timestamp, str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?', timestamp):
        result['log_timestamp'] = timestamp
    pid, activity = entry.get('processID'), entry.get('activityIdentifier')
    if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
        result['process_label'] = label('process:'+str(pid)+':'+process)
        if isinstance(activity, int) and not isinstance(activity, bool) and activity > 0:
            result['activity_label'] = label('activity:'+str(pid)+':'+str(activity))
    return result


def sanitize_attach_event(entry, label, service_ports=None, port_labels=None):
    if not isinstance(entry, dict):
        return None
    msg = entry.get('eventMessage')
    if not isinstance(msg, str):
        return None
    process = (entry.get('processImagePath') or '').rsplit('/', 1)[-1]
    stamp = entry.get('timestamp', '')
    if not isinstance(stamp, str) or not re.fullmatch(r'[0-9T :.+Z-]{19,40}', stamp):
        return None
    if process == 'rapportd' and 'RDLink: Found' in msg:
        return dict(attach_marker='rdlink_found', log_timestamp=stamp)
    if process not in ('usbmuxd', 'AMPDeviceDiscoveryAgent', 'AMPDevicesAgent', 'MobileDeviceUpdater'):
        return None
    start = re.search(r'StartService|start(?:ing|ed)?\s+service', msg, re.I)
    connect = 'usbmuxconnectbyport' in msg.lower()
    labels = [s for s in ('com.apple.mobile.notification_proxy', 'com.apple.mobileactivationd',
              'com.apple.mobile.house_arrest', 'com.apple.mobile.installation_proxy',
              'com.apple.afc', 'com.apple.atc') if re.search(r'(?<![\w.-])'+re.escape(s)+r'(?![\w.-])', msg)]
    if start or connect or labels:
        event = dict(attach_marker='service_start_text' if start else 'mux_connect_text' if connect else 'service_mention',
                     services=labels, process=process, log_timestamp=stamp)
        if service_ports is not None and (start or connect):
            tokens = re.findall(r'(?i)\bport\s*(?:[:=]\s*|\s+)(0x[0-9a-f]{1,4}|[0-9]{1,5})(?![\w.])', msg)
            ports = {int(t, 16 if t.lower().startswith('0x') else 10) for t in tokens}
            port = ports.pop() if len(ports) == 1 else 0
            event['explicit_port_visible'] = 0 < port <= 65535
            if event['explicit_port_visible'] and port_labels is not None:
                swapped = ((port & 255) << 8) | (port >> 8)
                for field, value in (('literal_port_label', port), ('swapped_port_label', swapped)):
                    event[field] = ('lockdown' if value == 62078 else
                                    port_labels.setdefault(value, 'p' + str(len(port_labels) + 1)))
            if event['explicit_port_visible'] and port != 62078:
                if connect:
                    event['prior_start_services_on_same_port'] = sorted(service_ports.get(port, ()))
                if start and len(labels) == 1:
                    service_ports.setdefault(port, set()).add(labels[0])
        return event


class TriggerLogTimeline:
    """Bounded in-memory Mac log reader; only sanitized events enter its queue."""
    def __init__(self, label, attach=False):
        self.label = label
        self.attach = attach
        self.service_ports = {}
        self.port_labels = {}
        self.events = queue.Queue(maxsize=128)
        self.process = None
        self.thread = None
        self.emitted = 0
        self.dropped = 0
        self.oversized = 0
        self.reader_failed = False
        self.started_at = time.monotonic()

    def start(self):
        predicate = 'process == "rapportd" OR process == "SidecarRelay" OR process == "SidecarDisplayAgent"'
        if self.attach:
            predicate = 'process IN {"usbmuxd","AMPDeviceDiscoveryAgent","AMPDevicesAgent","MobileDeviceUpdater"} OR (process == "rapportd" AND eventMessage CONTAINS "RDLink: Found")'
        try:
            self.process = subprocess.Popen(
                ['/usr/bin/log', 'stream', '--style', 'ndjson', '--level', 'debug', '--predicate', predicate],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            self.started_at = time.monotonic()
            self.thread = threading.Thread(target=self.read_stream, daemon=True)
            self.thread.start()
            return True
        except OSError:
            return False

    def read_stream(self):
        skipping = False
        try:
            while True:
                line = self.process.stdout.readline(65537)
                if not line:
                    break
                if skipping or len(line) > 65536:
                    if not skipping:
                        self.oversized += 1
                    skipping = not line.endswith(b'\n')
                    continue
                try:
                    entry = json.loads(line)
                    event = (sanitize_attach_event(entry, self.label, self.service_ports, self.port_labels) if self.attach
                             else sanitize_trigger_event(entry, self.label))
                except (ValueError, UnicodeError):
                    continue
                if event is not None:
                    event['observed_after_seconds'] = round(time.monotonic()-self.started_at, 2)
                    try:
                        self.events.put_nowait(event)
                    except queue.Full:
                        self.dropped += 1
        except Exception:
            self.reader_failed = True

    def drain(self, emit, phase):
        while True:
            try:
                event = self.events.get_nowait()
            except queue.Empty:
                return
            if self.emitted < 500:
                emit(dict(event, phase_when_drained=phase))
                self.emitted += 1
            else:
                self.dropped += 1

    def close(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=3)
            if self.thread is not None:
                self.thread.join(timeout=1)
            self.process.stdout.close()

    def summary(self):
        return {'trigger_log_summary': True, 'emitted_events': self.emitted,
                'dropped_events': self.dropped, 'oversized_lines': self.oversized,
                'reader_failed': self.reader_failed,
                'log_exit': self.process.poll() if self.process is not None else None,
                'absence_is_not_wire_absence': True,
                'scope': 'Mac process logs; not iPad callbacks or USB-only attribution'}


def map_usb_context(source):
    context = {}
    # The mapper prints only sanitized metadata, but polling should not flood output.
    with contextlib.redirect_stdout(io.StringIO()):
        exec(compile(source, '<usb-interface-mapper>', 'exec'), context)
    return context


def wait_for_fresh_usb(mapper, timeout, clock=time.monotonic, pause=time.sleep):
    """Require observed detachment, then wait for a unique ready USB5 link.

    This observes host enumeration, not the USB wire or an iPad daemon reset.
    The mapper uses only ioreg/ifconfig; no service or interface is changed.
    """
    initial = mapper()
    if initial.get('mapping_status') != 'parsed':
        raise ValueError('initial_usb_mapping_unavailable')
    if initial.get('interface_usb'):
        raise ValueError('start_with_ipad_disconnected_from_mac')
    started = clock()
    print('CONNECT_IPAD_TO_MAC_NOW: connect USB; keep current lock state; do not start Sidecar', flush=True)
    while clock()-started < timeout:
        context = mapper()
        elapsed = clock()-started
        if elapsed >= timeout:
            break
        if context.get('mapping_status') == 'parsed':
            links = [name for name, number in context['interface_usb'].items() if number == 5]
            if len(links) > 1:
                raise ValueError('multiple_usb_data5_interfaces')
            if len(links) == 1:
                addresses = [addr for addr, names in context['address_interfaces'].items()
                             if links[0] in names and ipaddress.IPv6Address(addr).is_link_local]
                if len(addresses) == 1:
                    print(json.dumps({'fresh_usb_enumeration': True,
                                      'detached_baseline_observed': True,
                                      'ready_after_seconds': round(elapsed, 2),
                                      'ipad_daemon_reset_proven': False}), flush=True)
                    return context
        pause(min(1, max(0, timeout-(clock()-started))))
    raise TimeoutError('fresh_usb_enumeration_timeout')


def capture_phases(baseline_seconds, active_seconds):
    phases = [('baseline', baseline_seconds)]
    if active_seconds:
        phases.append(('after_trigger', active_seconds))
    return phases


def dns_name(data, offset):
    labels, visited, end = [], set(), None
    while True:
        if offset >= len(data) or offset in visited or len(visited) >= 128:
            raise ValueError('invalid_dns_name')
        visited.add(offset)
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset+1 >= len(data):
                raise ValueError('truncated_pointer')
            if end is None:
                end = offset+2
            offset = ((length & 63) << 8) | data[offset+1]
            continue
        if length & 0xC0 or offset+1+length > len(data):
            raise ValueError('invalid_label')
        offset += 1
        if not length:
            return '.'.join(labels).lower()+'.', end if end is not None else offset
        labels.append(data[offset:offset+length].decode('ascii'))
        if sum(map(len, labels))+len(labels) > 254:
            raise ValueError('long_name')
        offset += length


def parse_response(data):
    if len(data) < 12:
        raise ValueError('short_dns')
    ident, flags, questions, answers, authority, extra = struct.unpack_from('!6H', data)
    if ident != 0x5343 or not flags & 0x8000 or flags & 0x7A0F:
        raise ValueError('unexpected_dns_header')
    if questions+answers+authority+extra > 512:
        raise ValueError('too_many_records')
    position = 12
    for _ in range(questions):
        _, position = dns_name(data, position)
        position += 4
        if position > len(data):
            raise ValueError('short_question')
    records = []
    for _ in range(answers+authority+extra):
        owner, position = dns_name(data, position)
        if position+10 > len(data):
            raise ValueError('short_record')
        kind, cls, ttl, size = struct.unpack_from('!HHIH', data, position)
        position += 10
        end = position+size
        if end > len(data):
            raise ValueError('short_rdata')
        value = None
        if kind == 12:
            value, consumed = dns_name(data, position)
            if consumed != end:
                raise ValueError('ptr_size')
        elif kind == 33:
            if size < 7:
                raise ValueError('short_srv')
            port = struct.unpack_from('!H', data, position+4)[0]
            target, consumed = dns_name(data, position+6)
            if consumed != end:
                raise ValueError('srv_size')
            value = (port, target)
        elif kind == 28 and size == 16:
            value = str(ipaddress.IPv6Address(data[position:end]))
        if cls & 0x7FFF == 1 and ttl and value is not None:
            records.append((owner, kind, value))
        position = end
    return records


def make_query():
    result = struct.pack('!6H', 0x5343, 0, len(SERVICES), 0, 0, 0)
    for service in SERVICES:
        result += b''.join(bytes([len(part)])+part.encode('ascii') for part in service.rstrip('.').split('.'))
        result += b'\0'+struct.pack('!HH', 12, 1)
    return result


def service_counts(records):
    counts = {}
    for service in SERVICES:
        counts[service] = {
            'ptr': sum(kind == 12 and owner == service for owner, kind, _ in records),
            'srv': sum(kind == 33 and owner.endswith('.'+service) for owner, kind, _ in records)}
    return counts


def collect(context, baseline_seconds, active_seconds):
    interface_usb, address_interfaces = context['interface_usb'], context['address_interfaces']
    canonical, label = context['canonical'], context['label']
    links = [name for name, number in interface_usb.items() if number == 5]
    if len(links) != 1:
        raise ValueError('unique_usb_data5_required')
    link = links[0]
    local = [addr for addr, names in address_interfaces.items()
             if link in names and ipaddress.IPv6Address(addr).is_link_local]
    if len(local) != 1:
        raise ValueError('unique_usb5_link_local_required')
    index = socket.if_nametoindex(link)
    probe = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
    probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
    probe.bind((local[0], 0, 0, index))
    probe.setblocking(False)
    query = make_query()
    started = time.monotonic()
    peers, endpoints, previous, seen = set(), {}, set(), set()
    totals = {}

    def emit(event):
        print(json.dumps(dict(elapsed_seconds=round(time.monotonic()-started, 2), **event)), flush=True)

    def snapshot(phase):
        result = subprocess.run(['/usr/sbin/lsof', '-nP', '-iTCP', '-FpcfntT'],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=3)
        rows, proc, pid, row = [], '', '', None

        def finish():
            if not row or 'endpoint' not in row or proc not in (
                    'rapportd', 'SidecarRelay', 'SidecarDisplayAgent', 'remoted'):
                return
            parts = row['endpoint'].split('->')
            remote_host, remote_port = '', 0
            if len(parts) == 2:
                host, _, port = parts[1].rpartition(':')
                remote_host = canonical(host)
                remote_port = int(port) if port.isdigit() else 0
            local_host = canonical(parts[0].rpartition(':')[0])
            matches = [peer for (peer, port), addresses in endpoints.items()
                       if remote_port == port and remote_host in addresses]
            rows.append({'process': proc, 'socket_label': label(pid+':'+row['fd']+':'+row['endpoint']),
                         'state': row.get('state', 'unknown'),
                         'local_usb5': link in address_interfaces.get(local_host, set()),
                         'rdlink_remote_matches': sorted(label(peer) for peer in matches)})
        for line in result.stdout.splitlines():
            if not line:
                continue
            key, value = line[0], line[1:]
            if key == 'p':
                finish(); row = None; pid = value; proc = ''
            elif key == 'c':
                proc = value
            elif key == 'f':
                finish(); row = {'fd': value}
            elif key == 'n' and row is not None:
                row['endpoint'] = value
            elif key == 'T' and value.startswith('ST=') and row is not None:
                row['state'] = value[3:]
        finish()
        current = {json.dumps(item, sort_keys=True) for item in rows}
        for item in sorted(current-previous):
            emit({'socket_change': 'present_or_added', 'phase': phase, 'socket': json.loads(item)})
        for item in sorted(previous-current):
            emit({'socket_change': 'removed', 'phase': phase, 'socket': json.loads(item)})
        previous.clear(); previous.update(current)
        if result.returncode:
            emit({'socket_visibility': 'limited', 'lsof_exit': result.returncode})

    emit({'capture_start': True, 'usb_data_interface': 5,
          'baseline_seconds': baseline_seconds, 'active_seconds': active_seconds,
          'discovery_only': active_seconds == 0,
          'socket_visibility': 'current SSH account', 'peer_identity_authenticated': False})
    print('BASELINE: keep Sidecar stopped', flush=True)
    timeline = TriggerLogTimeline(label) if context.get('TRACE_TRIGGER', False) else None
    try:
        if timeline is not None:
            emit({'trigger_log_start': timeline.start(),
                  'visibility': 'current SSH account; existing log visibility only',
                  'raw_messages_saved': False})
        for phase, duration in capture_phases(baseline_seconds, active_seconds):
            totals[phase] = {'multicast_queries': 0, 'unicast_queries': 0,
                             'valid_responses': 0, 'invalid_responses': 0,
                             'companion_responses': 0, 'remoted_responses': 0,
                             'rdlink_responses': 0}
            if phase == 'after_trigger':
                print('TRIGGER_SIDECAR_NOW: start Sidecar once on the Mac; leave it running', flush=True)
            deadline, next_query, next_snapshot = time.monotonic()+duration, 0, 0
            while time.monotonic() < deadline:
                now = time.monotonic()
                if now >= next_query:
                    probe.sendto(query, ('ff02::fb', 5353, 0, index))
                    totals[phase]['multicast_queries'] += 1
                    for peer in sorted(peers):
                        probe.sendto(query, (peer, 5353, 0, index))
                        totals[phase]['unicast_queries'] += 1
                    next_query = now+2
                if select.select([probe], [], [], .1)[0]:
                    packet, source = probe.recvfrom(65535)
                    received_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
                    peer = canonical(source[0])
                    if source[1] != 5353 or peer in address_interfaces or not ipaddress.IPv6Address(peer).is_link_local:
                        continue
                    try:
                        records = parse_response(packet)
                    except (ValueError, UnicodeError, struct.error):
                        totals[phase]['invalid_responses'] += 1
                        continue
                    totals[phase]['valid_responses'] += 1
                    if len(peers) < 4:
                        peers.add(peer)
                    counts = service_counts(records)
                    for service, key in zip(SERVICES, ('companion_responses', 'remoted_responses', 'rdlink_responses')):
                        if counts[service]['ptr'] or counts[service]['srv']:
                            totals[phase][key] += 1
                    ports = set()
                    for owner, kind, value in records:
                        if kind != 33 or not owner.endswith('._rdlink._tcp.local.'):
                            continue
                        port, target = value
                        if not port:
                            continue
                        addresses = {canonical(addr) for name, ty, addr in records if ty == 28 and name == target}
                        endpoints[(peer, port)] = addresses or {peer}
                        ports.add(port)
                    signature = (phase, peer, json.dumps(counts, sort_keys=True), tuple(sorted(ports)))
                    if signature not in seen:
                        seen.add(signature)
                        emit({'dns_observation': True, 'received_utc': received_at, 'phase': phase, 'peer_label': label(peer),
                              'records': counts, 'rdlink_ports': sorted(ports),
                              'query_profile': 'legacy_ipv6_ptr_three_services',
                              'query_transport_attribution': 'not_proven_per_response'})
                if time.monotonic() >= next_snapshot:
                    snapshot(phase)
                    next_snapshot = time.monotonic()+1
                if timeline is not None:
                    timeline.drain(emit, phase)
            emit({'phase_complete': phase, 'counts': totals[phase]})
    finally:
        probe.close()
        if timeline is not None:
            timeline.close()
            timeline.drain(emit, 'capture_end')
            emit(timeline.summary())
    emit({'capture_complete': True, 'peer_count': len(peers),
          'limit': 'DNS/socket candidates and optional Mac log markers; no TCP opening direction or authenticated trigger causality proven'})


if __name__ == '__main__':
    # Mapped context is prepended by the PowerShell runner, never read from disk on Mac.
    attach_trace = None
    try:
        if globals().get('FRESH_USB_BASELINE', False):
            if globals().get('TRACE_TRIGGER', False):
                attach_trace = TriggerLogTimeline(None, attach=True)
                if not attach_trace.start():
                    raise ValueError('attach_log_unavailable')
            globals().update(wait_for_fresh_usb(
                lambda: map_usb_context(MAPPER_SOURCE), USB_WAIT_SECONDS))
        collect(globals(), BASELINE_SECONDS, ACTIVE_SECONDS)
    except Exception as error:
        safe_reasons = {'initial_usb_mapping_unavailable', 'attach_log_unavailable',
                        'start_with_ipad_disconnected_from_mac',
                        'multiple_usb_data5_interfaces', 'fresh_usb_enumeration_timeout'}
        print(json.dumps({'capture_failed': True, 'error_type': type(error).__name__,
                          'reason': str(error) if str(error) in safe_reasons else 'details_omitted',
                          'stage': 'fresh_usb_or_capture' if globals().get('FRESH_USB_BASELINE', False) else 'capture',
                          'details_omitted': True}), flush=True)
        raise SystemExit(2)
    finally:
        if attach_trace is not None:
            attach_trace.close()
            attach_trace.drain(lambda row: print(json.dumps(row), flush=True), 'fresh_attach')
            print(json.dumps(dict(attach_log_summary=True, **attach_trace.summary())), flush=True)
