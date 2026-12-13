"""One manually marked USB/Sidecar lifecycle, with sanitized metadata only.

COMMON_SOURCE and MAPPER_SOURCE are supplied in memory by the Windows runner.
No credential reads, packet files, log configuration or privileged operations.
"""
import hashlib
import ipaddress
import json
import os
import queue
import re
import select
import socket
import subprocess
import sys
import threading
import time

PROCESSES = ('rapportd', 'SidecarRelay', 'SidecarDisplayAgent', 'remoted', 'usbmuxd')
SERVICES = ('_companion-link._tcp', '_remoted._tcp', '_rdlink._tcp')


def browse_event(line, service, label):
    match = re.match(r'^\S+\s+(Add|Rmv)\s+\S+\s+(\d+)\s+(\S+)\s+(\S+)\s+(.+)$', line)
    if not match:
        return None
    change, index, domain, regtype, instance = match.groups()
    if regtype.rstrip('.') != service or domain != 'local.':
        return None
    return {'event': 'bonjour_change', 'change': change, 'service': service,
            'interface_index': int(index), 'instance_label': label(service+'|'+instance)}


def socket_rows(text, context, label):
    rows, process, pid, row = [], '', '', None
    canonical = context['canonical']
    def endpoint(value):
        host, _, port = value.rpartition(':')
        host = canonical(host)
        interfaces = sorted({context['interface_usb'][name]
                             for name in context['address_interfaces'].get(host, set())
                             if name in context['interface_usb']})
        return {'address_label': label('address:'+host), 'usb_data_interfaces': interfaces,
                'port': int(port) if port.isdigit() else None}
    def finish():
        if not row or 'endpoint' not in row or process not in PROCESSES:
            return
        parts = row['endpoint'].split('->', 1)
        rows.append({'process': process, 'process_label': label('process:'+pid+':'+process),
                     'socket_label': label('socket:'+pid+':'+row['fd']+':'+row['endpoint']),
                     'protocol': row.get('protocol', 'other'),
                     'state': row.get('state', 'unknown'), 'local': endpoint(parts[0]),
                     'remote': endpoint(parts[1]) if len(parts) == 2 else None})
    for line in text.splitlines():
        if not line:
            continue
        key, value = line[0], line[1:]
        if key == 'p':
            finish(); row = None; pid = value; process = ''
        elif key == 'c':
            process = value
        elif key == 'f':
            finish(); row = {'fd': value}
        elif row is not None:
            if key == 'n': row['endpoint'] = value
            elif key == 'P': row['protocol'] = value if value in ('TCP', 'UDP') else 'other'
            elif key == 'T' and value.startswith('ST='):
                state = value[3:]
                row['state'] = state if state in ('LISTEN', 'ESTABLISHED', 'CLOSE_WAIT',
                    'TIME_WAIT', 'FIN_WAIT_1', 'FIN_WAIT_2', 'SYN_SENT', 'SYN_RCVD',
                    'CLOSING', 'LAST_ACK', 'CLOSED') else 'other'
    finish()
    return rows


def process_rows(text, label):
    result = []
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        name = parts[1].rsplit('/', 1)[-1]
        if name in PROCESSES:
            result.append({'process': name, 'process_label': label('process:'+parts[0]+':'+name)})
    return result


def differences(previous, rows):
    current = {json.dumps(row, sort_keys=True) for row in rows}
    def keyed(items):
        result = {}
        for item in items:
            row = json.loads(item)
            result[row.get('socket_label', row.get('process_label'))] = row
        return result
    before, after = keyed(previous), keyed(current)
    return current, [('present_or_added', after[key]) for key in sorted(after.keys()-before.keys())] + [
        ('removed', before[key]) for key in sorted(before.keys()-after.keys())] + [
        ('changed', after[key]) for key in sorted(before.keys() & after.keys()) if before[key] != after[key]]


class Browsers:
    def __init__(self, label):
        self.label, self.events, self.children = label, queue.Queue(256), []
        self.dropped, self.reader_failures = 0, 0

    def start(self):
        states = []
        for service in SERVICES:
            try:
                child = subprocess.Popen(['/usr/bin/dns-sd', '-B', service, 'local.'],
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                thread = threading.Thread(target=self.read, args=(child, service), daemon=True)
                self.children.append((service, child, thread)); thread.start()
                states.append({'service': service, 'subprocess_started': True})
            except OSError:
                states.append({'service': service, 'subprocess_started': False})
        return states

    def read(self, child, service):
        skipping = False
        try:
            while True:
                line = child.stdout.readline(8193)
                if not line:
                    return
                if skipping or len(line) > 8192:
                    skipping = not line.endswith(b'\n'); self.dropped += 1
                    continue
                event = browse_event(line.decode('utf-8', 'replace').strip(), service, self.label)
                if event is not None:
                    event['observed_monotonic'] = time.monotonic()
                    try: self.events.put_nowait(event)
                    except queue.Full: self.dropped += 1
        except Exception:
            self.reader_failures += 1

    def close(self):
        states = []
        for service, child, thread in self.children:
            natural_exit = child.poll()
            if natural_exit is None:
                child.terminate()
                try: child.wait(timeout=2)
                except subprocess.TimeoutExpired: child.kill(); child.wait(timeout=2)
            thread.join(timeout=1); child.stdout.close()
            states.append({'service': service, 'exit_before_cleanup': natural_exit,
                           'reader_still_alive': thread.is_alive()})
        return states


class Lifecycle:
    def __init__(self, common, mapper_source, action_timeout):
        self.common, self.mapper_source, self.action_timeout = common, mapper_source, action_timeout
        self.started, self.salt = time.monotonic(), os.urandom(32)
        self.phase, self.stdin_buffer = 'initializing', b''
        self.context, self.known_indices = None, {}
        self.previous_sockets, self.previous_processes = set(), set()
        self.dns, self.dns_link, self.peers = None, None, set()
        self.next_map = self.next_snapshot = self.next_query = 0
        self.trace = common['TriggerLogTimeline'](self.label)
        self.browsers = Browsers(self.label)
        self.counts = {'mapping_samples': 0, 'mapping_errors': 0, 'socket_samples': 0,
                       'socket_errors': 0, 'process_samples': 0, 'process_errors': 0,
                       'dns_queries': 0, 'dns_responses': 0, 'invalid_dns_responses': 0,
                       'max_mapping_seconds': 0}
        self.phase_counts, self.seen_dns = {}, set()
        self.last_interface_state = None
        self.usb_application_sockets = set()

    def label(self, value):
        return hashlib.sha256(self.salt+value.encode()).hexdigest()[:12]

    def emit(self, event):
        print(json.dumps(dict(elapsed_seconds=round(time.monotonic()-self.started, 3),
                              phase=self.phase, **event)), flush=True)

    def mapped(self):
        return self.context is not None and self.context.get('mapping_status') == 'parsed'

    def ready(self):
        return self.dns is not None

    def absent(self):
        return self.mapped() and not self.context['interface_usb']

    def update_mapping(self):
        before = time.monotonic()
        context = self.common['map_usb_context'](self.mapper_source)
        self.counts['mapping_samples'] += 1
        self.counts['max_mapping_seconds'] = max(self.counts['max_mapping_seconds'],
                                                round(time.monotonic()-before, 3))
        if context.get('mapping_status') != 'parsed':
            self.counts['mapping_errors'] += 1
            self.context = None
            self.close_dns()
            self.emit({'event': 'mapping_unavailable'})
            return
        self.context = context
        mapping = context['interface_usb']
        interfaces = []
        for name, number in mapping.items():
            try:
                index = socket.if_nametoindex(name)
                self.known_indices[index] = number
                interfaces.append({'interface_index': index, 'usb_data_interface': number,
                                   'local_address_labels': sorted(self.label('address:'+addr)
                                     for addr, names in context['address_interfaces'].items() if name in names)})
            except OSError:
                pass
        state = json.dumps({'data_interfaces': sorted(mapping.values()),
                            'interfaces': sorted(interfaces, key=lambda row: row['interface_index'])}, sort_keys=True)
        if state != self.last_interface_state:
            self.emit({'event': 'usb_mapping_change', 'data_interfaces': sorted(mapping.values()),
                       'interfaces': interfaces, 'sample_duration_seconds': round(time.monotonic()-before, 3)})
            self.last_interface_state = state
        links = [name for name, number in mapping.items() if number == 5]
        addresses = [(name, addr) for name in links for addr, names in context['address_interfaces'].items()
                     if name in names and ipaddress.IPv6Address(addr).is_link_local]
        if len(links) != 1 or len(addresses) != 1:
            self.close_dns()
            return
        name, address = addresses[0]
        if self.dns_link == (name, address):
            return
        self.close_dns()
        index = socket.if_nametoindex(name)
        probe = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
            probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
            probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
            probe.bind((address, 0, 0, index)); probe.setblocking(False)
        except Exception:
            probe.close(); raise
        self.dns, self.dns_link = probe, (name, address)
        self.emit({'event': 'dns_probe_ready', 'usb_data_interface': 5})

    def close_dns(self):
        if self.dns is not None: self.dns.close()
        self.dns = self.dns_link = None
        self.peers.clear()

    def snapshot(self):
        if not self.mapped():
            return
        for kind, argv in (
                ('socket', ['/usr/sbin/lsof', '-nP', '-iTCP', '-iUDP', '-FpcfntPT']),
                ('process', ['/bin/ps', '-axo', 'pid=,comm='])):
            try:
                result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                        text=True, timeout=3)
                if result.returncode or len(result.stdout) > 4*1024*1024:
                    raise ValueError('snapshot_unavailable')
                self.counts[kind+'_samples'] += 1
                rows = socket_rows(result.stdout, self.context, self.label) if kind == 'socket' else process_rows(result.stdout, self.label)
                previous = getattr(self, 'previous_'+kind+'s' if kind == 'socket' else 'previous_processes')
                current, changes = differences(previous, rows)
                if kind == 'socket':
                    self.previous_sockets = current
                    self.usb_application_sockets = {row['socket_label'] for row in rows
                        if row['process'] in ('SidecarRelay', 'SidecarDisplayAgent') and
                        row['state'] == 'ESTABLISHED' and row['local']['usb_data_interfaces']}
                else:
                    self.previous_processes = current
                for change, row in changes:
                    self.emit({'event': kind+'_change', 'change': change, kind: row})
            except (OSError, ValueError, subprocess.TimeoutExpired):
                self.counts[kind+'_errors'] += 1
                self.emit({'event': kind+'_snapshot_unavailable'})

    def poll_dns(self):
        if self.dns is None:
            return
        try:
            index = socket.if_nametoindex(self.dns_link[0])
            if time.monotonic() >= self.next_query:
                query = self.common['make_query']()
                for peer in ['ff02::fb']+sorted(self.peers):
                    self.dns.sendto(query, (peer, 5353, 0, index))
                    self.counts['dns_queries'] += 1
                self.next_query = time.monotonic()+2
            for _ in range(32):
                if not select.select([self.dns], [], [], 0)[0]: break
                data, source = self.dns.recvfrom(65535)
                peer = self.context['canonical'](source[0])
                if source[1] != 5353 or peer in self.context['address_interfaces'] or not ipaddress.IPv6Address(peer).is_link_local:
                    continue
                try: records = self.common['parse_response'](data)
                except (ValueError, UnicodeError):
                    self.counts['invalid_dns_responses'] += 1; continue
                self.counts['dns_responses'] += 1
                if len(self.peers) < 4: self.peers.add(peer)
                counts = self.common['service_counts'](records)
                for service, values in counts.items():
                    if values['ptr'] or values['srv']:
                        self.phase_counts[service] = self.phase_counts.get(service, 0)+1
                endpoints = [{'service': service, 'port': value[0],
                              'target_label': self.label('target:'+value[1]),
                              'address_labels': [self.label('address:'+self.context['canonical'](addr))
                                for owner2, type2, addr in records if type2 == 28 and owner2 == value[1]]}
                             for owner, kind, value in records if kind == 33
                             for service in SERVICES if owner.endswith('.'+service+'.local.')]
                observation = {'event': 'dns_observation', 'peer_label': self.label('address:'+peer),
                               'records': counts, 'endpoints': endpoints,
                               'usb_data_interface': 5, 'peer_authenticated': False}
                signature = (self.phase, json.dumps(observation, sort_keys=True))
                if signature not in self.seen_dns:
                    self.seen_dns.add(signature); self.emit(observation)
        except OSError:
            self.emit({'event': 'dns_transport_unavailable'}); self.close_dns()

    def tick(self):
        if time.monotonic() >= self.next_map:
            self.update_mapping(); self.next_map = time.monotonic()+2
        self.poll_dns()
        if time.monotonic() >= self.next_snapshot:
            self.snapshot(); self.next_snapshot = time.monotonic()+1
        self.trace.drain(lambda row: self.emit(dict(row, event='mac_log')), self.phase)
        while True:
            try: event = self.browsers.events.get_nowait()
            except queue.Empty: break
            event['observed_after_seconds'] = round(event.pop('observed_monotonic')-self.started, 3)
            event['usb_data_interface'] = self.known_indices.get(event['interface_index'])
            event['usb_attribution'] = 'mapped_during_capture' if event['usb_data_interface'] is not None else 'unmapped'
            self.emit(event)

    def phase_begin(self, name):
        self.phase, self.phase_counts = name, {}
        self.emit({'event': 'phase_begin'})

    def phase_end(self):
        self.emit({'event': 'phase_end', 'service_response_counts': self.phase_counts,
                   'usb_application_sockets': len(self.usb_application_sockets),
                   'coverage_counts': dict(self.counts)})

    def observe(self, name, seconds):
        self.phase_begin(name)
        deadline = time.monotonic()+seconds
        while time.monotonic() < deadline:
            self.tick(); time.sleep(.1)
        self.phase_end()

    def action(self, name, prompt, condition=None):
        self.phase_begin('wait_'+name)
        self.emit({'event': 'operator_action', 'action': name, 'prompt': prompt,
                   'timeout_seconds': self.action_timeout})
        deadline, acknowledgement = time.monotonic()+self.action_timeout, None
        while time.monotonic() < deadline:
            self.tick()
            if select.select([sys.stdin], [], [], .1)[0]:
                chunk = os.read(sys.stdin.fileno(), 4096)
                if not chunk: raise RuntimeError('operator_channel_closed')
                self.stdin_buffer += chunk
                if len(self.stdin_buffer) > 8192: raise RuntimeError('operator_channel_invalid')
                while b'\n' in self.stdin_buffer:
                    line, self.stdin_buffer = self.stdin_buffer.split(b'\n', 1)
                    try: message = json.loads(line)
                    except (ValueError, UnicodeError): continue
                    if isinstance(message, dict) and message.get('ack') == name and message.get('result') in ('done', 'failed'):
                        acknowledgement = message['result']
                        self.emit({'event': 'operator_ack', 'action': name, 'result': acknowledgement})
            if acknowledgement is not None and (condition is None or condition()):
                self.phase_end(); return acknowledgement
            if acknowledgement == 'failed' and condition is not None:
                raise RuntimeError('physical_action_failed')
        self.emit({'event': 'operator_action_timeout', 'action': name,
                   'ack_received': acknowledgement is not None})
        raise TimeoutError('lifecycle_action_timeout')

    def run(self):
        try:
            self.emit({'event': 'capture_start', 'capture_kind': 'full_usb_sidecar_lifecycle',
                       'scope': 'Mac logs, DNS-SD, process and TCP/UDP metadata; no packet bodies or credentials',
                       'action_timeout_seconds': self.action_timeout,
                       'include_reconnect': globals().get('INCLUDE_RECONNECT', False),
                       'snapshot_min_interval_seconds': 1, 'mapping_min_interval_seconds': 2,
                       'brief_unlogged_transitions_may_be_missed': True})
            self.emit({'event': 'trigger_log_start', 'subprocess_started': self.trace.start()})
            self.emit({'event': 'bonjour_browse_start', 'services': self.browsers.start()})
            self.update_mapping()
            if not self.absent(): raise RuntimeError('start_with_usb_disconnected')
            self.observe('usb_detached_before', 5)
            if not self.absent(): raise RuntimeError('usb_connected_before_prompt')
            self.action('connect_usb', 'CONNECT_USB_NOW: connect iPad to Mac USB; ENTER after connecting, F on failure.', self.ready)
            self.observe('usb_connected_sidecar_idle', 12)
            self.action('start_sidecar', 'START_SIDECAR_NOW: connect once in Displays; handle any PIN/approval. ENTER when desktop is visible, F if it fails.')
            self.observe('sidecar_active', ACTIVE_SECONDS)
            if globals().get('INCLUDE_RECONNECT', False):
                self.action('interrupt_usb', 'UNPLUG_ACTIVE_USB_NOW: unplug USB while Sidecar stays open; do not stop Sidecar. ENTER after unplugging.', self.absent)
                self.observe('sidecar_open_usb_missing', 15)
                self.action('reconnect_usb', 'RECONNECT_USB_NOW: reconnect the cable only; do not click Sidecar or enter a new PIN. ENTER after plugging in.', self.ready)
                self.observe('sidecar_auto_reconnect', ACTIVE_SECONDS)
                self.action('confirm_auto_recovery', 'CHECK_AUTO_RECOVERY: ENTER if the desktop resumed automatically with no click/PIN, F otherwise. Keep Sidecar open.')
            self.action('stop_sidecar', 'STOP_SIDECAR_NOW: stop Sidecar, keep USB connected. ENTER when stopped, F on failure.')
            self.observe('sidecar_stopped_usb_connected', STOP_SECONDS)
            self.action('disconnect_usb', 'DISCONNECT_USB_NOW: unplug iPad USB from Mac. ENTER after unplugging, F on failure.', self.absent)
            self.observe('usb_detached_after', 12)
            self.emit({'event': 'lifecycle_complete', 'wire_trigger_proven': False,
                       'process_socket_changes_are_not_causal_proof': True})
        finally:
            self.close_dns()
            browse_states = self.browsers.close()
            log_process = getattr(self.trace, 'process', None)
            log_exit_before_cleanup = log_process.poll() if log_process is not None else None
            self.trace.close()
            self.trace.drain(lambda row: self.emit(dict(row, event='mac_log')), 'capture_end')
            self.emit(dict(self.trace.summary(), event='trigger_log_summary'))
            self.emit({'event': 'coverage_summary', 'counts': self.counts,
                       'bonjour_children': browse_states, 'bonjour_dropped': self.browsers.dropped,
                       'bonjour_reader_failures': self.browsers.reader_failures,
                       'log_exit_before_cleanup': log_exit_before_cleanup,
                       'missing_logs_or_dns_are_not_proof_of_protocol_absence': True})


if __name__ == '__main__':
    try:
        common = {'__name__': 'sidecar_usb_activation_capture'}
        exec(compile(COMMON_SOURCE, '<common-capture>', 'exec'), common)
        Lifecycle(common, MAPPER_SOURCE, ACTION_TIMEOUT).run()
    except Exception as error:
        safe = {'start_with_usb_disconnected', 'usb_connected_before_prompt',
                'operator_channel_closed', 'operator_channel_invalid', 'lifecycle_action_timeout',
                'physical_action_failed'}
        print(json.dumps({'event': 'capture_failed', 'error_type': type(error).__name__,
                          'reason': str(error) if str(error) in safe else 'details_omitted'}), flush=True)
        raise SystemExit(2)
