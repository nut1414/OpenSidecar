"""Re-read a bounded historical Mac log interval; emit allowlisted metadata only."""
import hashlib
import json
import os
import re
import select
import subprocess
import time

FIELDS = ('_clSrv', '_auTy', '_srvT', '_sid', '_dCapF', '_cf', '_dC', '_forcedRole',
          '_pubID', '_idsID', '_i', '_sigRP', '_sig', '_streamType', '_streamID', '_streamKey',
          'model', 'name', '_osV', '_sv')
METHODS = ('_clientStartSession', '_receivedSystemInfo', '_identityProofsAdd',
           '_identityProofsVerify', '_serverEnsureStarted', '_serverEnsureStopped',
           '_serverTCPEnsureStarted', '_serverTCPEnsureStopped',
           '_serverBonjourEnsureStarted', '_serverBonjourEnsureStopped',
           'remoteDisplayActivateSession', 'remoteDisplayActivateServer',
           'remoteDisplayStartServerSessionID', 'relaySessionOpen')


def summarize(entry, label, base_sanitizer):
    if not isinstance(entry, dict): return None
    path, message = entry.get('processImagePath'), entry.get('eventMessage')
    if not isinstance(path, str) or not isinstance(message, str) or len(message) > 65536:
        return None
    process = path.rsplit('/', 1)[-1]
    if process not in ('rapportd', 'SidecarRelay', 'SidecarDisplayAgent', 'usbmuxd', 'remoted'):
        return None
    methods = [method for method in METHODS if method in message]
    contexts = [word for word in ('RDLink', 'CLinkCnx', 'RemoteDisplay', 'USB', 'lockdown', 'PairResume')
                if re.search(r'(?<![A-Za-z0-9_])'+word, message, re.I)]
    base = base_sanitizer(entry, label)
    if base is None and not methods and not contexts: return None
    result = dict(base or {}, event='history_observation', process=process,
                  methods_mentioned=methods, context_hints=contexts,
                  fields_visible=[field for field in FIELDS if re.search(
                      r'''(?<![A-Za-z0-9_])["']?'''+re.escape(field)+r'''["']?\s*[:=]''', message)],
                  private_redaction_present='<private>' in message,
                  service_literals_mentioned=[service for service in ('_rdlink._tcp', 'com.apple.sidecar',
                      'com.apple.sidecar.display', 'com.apple.continuitycapture')
                      if re.search(re.escape(service)+r'(?![A-Za-z0-9_.-])', message)],
                  wire_or_admission_proven=False)
    if 'log_timestamp' not in result:
        value = entry.get('timestamp')
        if isinstance(value, str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?', value):
            result['log_timestamp'] = value
    return result


def collect(common, start, end):
    salt = os.urandom(32)
    label = lambda value: hashlib.sha256(salt+value.encode()).hexdigest()[:12]
    counts = {'lines_read': 0, 'selected': 0, 'emitted': 0, 'oversized': 0,
              'redacted_selected': 0, 'emission_limit': 2000}
    predicate = 'process == "rapportd" OR process == "SidecarRelay" OR process == "SidecarDisplayAgent" OR process == "usbmuxd" OR process == "remoted"'
    child = None
    print(json.dumps({'event': 'history_start', 'start_mac_local': start, 'end_mac_local': end,
                      'raw_messages_saved': False, 'capture_repeated': False}), flush=True)
    timed_out = False
    try:
        child = subprocess.Popen(['/usr/bin/log', 'show', '--style', 'ndjson', '--info', '--debug',
                                  '--start', start, '--end', end, '--predicate', predicate],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        deadline, pending, skipping = time.monotonic()+45, b'', False
        eof = False
        while time.monotonic() < deadline and not eof:
            if not select.select([child.stdout], [], [], .1)[0]: continue
            data = os.read(child.stdout.fileno(), 65536)
            if not data: eof = True; break
            pending += data
            while b'\n' in pending:
                line, pending = pending.split(b'\n', 1)
                if skipping or len(line) > 65536:
                    skipping = False; counts['oversized'] += 1; continue
                counts['lines_read'] += 1
                try: entry = json.loads(line)
                except (ValueError, UnicodeError): continue
                event = summarize(entry, label, common['sanitize_trigger_event'])
                if event is not None:
                    counts['selected'] += 1
                    if event['private_redaction_present']: counts['redacted_selected'] += 1
                    if counts['emitted'] < counts['emission_limit']:
                        print(json.dumps(event), flush=True); counts['emitted'] += 1
            if len(pending) > 65536:
                pending = b''; skipping = True
        timed_out = not eof
        if eof: child.wait(timeout=3)
    finally:
        exit_before_cleanup = child.poll() if child is not None else None
        if child is not None:
            if child.poll() is None:
                child.terminate()
                try: child.wait(timeout=2)
                except subprocess.TimeoutExpired: child.kill(); child.wait(timeout=2)
            child.stdout.close()
        print(json.dumps({'event': 'history_summary', 'counts': counts, 'timed_out': timed_out,
                          'exit_before_cleanup': exit_before_cleanup,
                          'missing_or_redacted_fields_remain_unknown': True}), flush=True)
    return 0 if exit_before_cleanup == 0 and not timed_out else 2


if __name__ == '__main__':
    try:
        common = {'__name__': 'sidecar_usb_activation_capture'}
        exec(compile(COMMON_SOURCE, '<common-capture>', 'exec'), common)
        raise SystemExit(collect(common, START_TIME, END_TIME))
    except Exception as error:
        print(json.dumps({'event': 'history_failed', 'error_type': type(error).__name__,
                          'details_omitted': True}), flush=True)
        raise SystemExit(2)
