"""Bounded LLDB observer for the Sidecar relay's PLAINTEXT app-level sends.

The Sidecar app-level sendRequestID:/sendEventID: run in the SidecarRelay /
SidecarDisplayAgent processes (not rapportd), where the request/event id and the
message dictionary are still plaintext, before RPConnection encrypts them. This
observer attaches to that agent (already running, else waits for its launch),
hooks the RPCompanionLinkClient / RPRemoteDisplaySession send selectors, and
reports the id token, the channel (from the sending class) and the dictionary's
KEY NAMES — protocol field names, not values. It never reads a value, an object
description or packet bytes; identifiers are only emitted as bounded printable
tokens. No protocol messages are sent and no settings are changed.
"""
import json
import time
import lldb

PREFIX = 'OS2_RELAY '
WINDOW_SECONDS = 90
LIMIT = 128
# Agent processes to observe, in order. Each spawns when Sidecar starts.
TARGET_PROCESSES = ('SidecarRelay', 'SidecarDisplayAgent')
# API objects whose class names the transport channel.
HOOKS = (
    ('RPRemoteDisplaySession', 'rdlink'),
    ('RPCompanionLinkClient', 'companion'),
)
SEND_SELECTORS = {
    'sendRequestID:request:options:responseHandler:': 'request',
    'sendRequestID:request:destinationID:options:responseHandler:': 'request',
    '_sendRequestID:request:destinationID:options:responseHandler:': 'request',
    'sendEventID:event:options:completion:': 'event',
    'sendEventID:event:destinationID:options:completion:': 'event',
    '_sendEventID:event:destinationID:options:completion:': 'event',
}
RESPOND_EXPR = ('(unsigned long long)(BOOL)'
                '[(Class)objc_getClass("%s") instancesRespondToSelector:@selector(%s)]')
IMP_EXPR = ('(unsigned long long)(void*)'
            '[(Class)objc_getClass("%s") instanceMethodForSelector:@selector(%s)]')
SITES = {}
CONNECTIONS = {}
ROWS = []
START = 0
ERRORS = 0
HITS = 0
PARTIAL = 0


def emit(event, **fields):
    print(PREFIX + json.dumps(dict(event=event, **fields)), flush=True)


def scalar(frame, expression, timeout_us=300000):
    options = lldb.SBExpressionOptions()
    options.SetLanguage(lldb.eLanguageTypeObjC_plus_plus)
    options.SetIgnoreBreakpoints(True)
    options.SetUnwindOnError(True)
    options.SetTimeoutInMicroSeconds(timeout_us)
    value = frame.EvaluateExpression(expression, options)
    if value.GetError().Fail():
        raise ValueError('scalar_unavailable')
    return value.GetValueAsUnsigned()


def read_cstring(frame, pointer, limit=1024):
    if not pointer:
        return ''
    process = frame.GetThread().GetProcess()
    error = lldb.SBError()
    text = process.ReadCStringFromMemory(pointer, limit, error)
    if error.Fail():
        raise ValueError('cstring_unavailable')
    return text or ''


def soft(func, default):
    global PARTIAL
    try:
        return func()
    except Exception:
        PARTIAL += 1
        return default


# Simple single-message-send primitives. Inside a breakpoint callback lldb's
# evaluator rejects statement-expressions ({ ... }) and object allocation, so
# every introspection below is one plain send; the logic is assembled in Python.
def _is_kind(frame, ptr, cls):
    return scalar(frame, '(unsigned long long)[(id)0x%x isKindOfClass:[%s class]]' % (ptr, cls))


def _msg_uint(frame, ptr, selector):
    return scalar(frame, '(unsigned long long)[(id)0x%x %s]' % (ptr, selector))


def _obj(frame, send):
    return scalar(frame, '(unsigned long long)(void*)' + send)


def _nsstring(frame, ptr, limit=128):
    p = scalar(frame, '(unsigned long long)(const char*)[(id)0x%x UTF8String]' % ptr)
    return read_cstring(frame, p, limit)


def _printable(text):
    return bool(text) and all(32 <= ord(c) <= 126 for c in text)


def _describe_value(frame, vptr):
    """Compact type+size for a dict value: n<int> (full number), s/d<len>
    (string/data length only, never the bytes), D/A<count>."""
    if not vptr:
        return '?'
    for cls, code, selector in (('NSNumber', 'n', 'unsignedLongLongValue'),
                                ('NSString', 's', 'length'),
                                ('NSData', 'd', 'length'),
                                ('NSDictionary', 'D', 'count'),
                                ('NSArray', 'A', 'count')):
        if soft(lambda cls=cls: _is_kind(frame, vptr, cls), 0) == 1:
            return code + str(soft(lambda selector=selector: _msg_uint(frame, vptr, selector), 0))
    return '?'


def import_error_category(message):
    text = (message or '').lower()
    if 'timed out' in text or 'timeout' in text:
        return 'timeout'
    if 'no result' in text or 'no value' in text or 'void' in text:
        return 'no_value'
    if 'sdk' in text or 'sysroot' in text:
        return 'sdk_unavailable'
    if 'module' in text and ('not found' in text or 'could not' in text or 'failed' in text):
        return 'module_unavailable'
    if 'frame' in text or 'context' in text:
        return 'expression_context'
    return 'other'


def prepare_foundation(debugger, frame):
    result = lldb.SBCommandReturnObject()
    debugger.GetCommandInterpreter().HandleCommand(
        'expression -l objective-c++ -- @import Foundation', result)
    options = lldb.SBExpressionOptions()
    options.SetLanguage(lldb.eLanguageTypeObjC_plus_plus)
    options.SetTimeoutInMicroSeconds(3000000)
    options.SetUnwindOnError(True)
    probe = frame.EvaluateExpression('(unsigned long long)sizeof(NSRange)', options)
    error = probe.GetError()
    if not error.Fail() and probe.GetValueAsUnsigned() == 16:
        objc = lldb.SBCommandReturnObject()
        debugger.GetCommandInterpreter().HandleCommand(
            'expression -l objective-c++ -- @import ObjectiveC', objc)
        return True, {'import_command_succeeded': result.Succeeded(),
                      'foundation_types_verified': True,
                      'objc_runtime_imported': objc.Succeeded()}
    category = import_error_category(result.GetError()) if not result.Succeeded() else \
        import_error_category(error.GetCString() if error.Fail() else '')
    return False, {'import_command_succeeded': result.Succeeded(),
                   'foundation_types_verified': False, 'diagnostic_category': category}


def capture_cb(frame, bp_location, internal_dict):
    global ERRORS, HITS, PARTIAL
    if len(ROWS) >= LIMIT:
        return False
    try:
        address = bp_location.GetAddress().GetLoadAddress(frame.GetThread().GetProcess().GetTarget())
        site = SITES[address]
        kind, channel = site['kind'], site['channel']
        HITS += 1
        regs = [frame.FindRegister(name) for name in ('rdi', 'rdx', 'rcx')]
        if not all(reg.IsValid() for reg in regs):
            raise ValueError('register_unavailable')
        obj, identifier, body = [reg.GetValueAsUnsigned() for reg in regs]
        # Identifier. If messaging the register faults it is a primitive code,
        # emitted straight from the register; else read string / number.
        event_code = None
        name = 'omitted'
        try:
            ident_is_string = _is_kind(frame, identifier, 'NSString') == 1
            ident_is_object = True
        except ValueError:
            PARTIAL += 1
            ident_is_object = False
        if not ident_is_object:
            event_code = identifier
            name = '#%d' % identifier
        elif ident_is_string:
            text = soft(lambda: _nsstring(frame, identifier), '')
            name = text if (_printable(text) and len(text) <= 128) else 'omitted'
        elif soft(lambda: _is_kind(frame, identifier, 'NSNumber'), 0) == 1:
            event_code = soft(lambda: _msg_uint(frame, identifier, 'unsignedLongLongValue'), None)
            name = ('#%d' % event_code) if event_code is not None else 'omitted'
        if obj not in CONNECTIONS:
            CONNECTIONS[obj] = len(CONNECTIONS) + 1
        row = dict(kind=kind, channel=channel, connection=CONNECTIONS[obj],
                   elapsed_seconds=round(time.monotonic() - START, 3), identifier=name)
        if event_code is not None:
            row['event_code'] = event_code
        # Body dictionary: enumerate keys/value-types with simple sends only.
        if soft(lambda: _is_kind(frame, body, 'NSDictionary'), 0) != 1:
            row['dictionary_valid'] = False
        else:
            row['dictionary_valid'] = True
            count = soft(lambda: _msg_uint(frame, body, 'count'), 0)
            row['dictionary_count'] = count
            fields = []
            keys_ptr = soft(lambda: _obj(frame, '[(id)0x%x allKeys]' % body), 0)
            if keys_ptr and 0 < count <= 32:
                kcount = soft(lambda: _msg_uint(frame, keys_ptr, 'count'), 0)
                for i in range(min(count, kcount)):
                    kptr = soft(lambda i=i: _obj(frame, '[(id)0x%x objectAtIndex:%d]' % (keys_ptr, i)), 0)
                    if not kptr:
                        continue
                    if soft(lambda: _is_kind(frame, kptr, 'NSNumber'), 0) == 1:
                        krepr = '#%d' % soft(lambda: _msg_uint(frame, kptr, 'unsignedLongLongValue'), 0)
                    elif soft(lambda: _is_kind(frame, kptr, 'NSString'), 0) == 1:
                        ks = soft(lambda: _nsstring(frame, kptr, 48), '')
                        krepr = ks if (_printable(ks) and len(ks) <= 48) else '?'
                    else:
                        krepr = '?'
                    vptr = soft(lambda: _obj(frame, '[(id)0x%x objectForKey:(id)0x%x]' % (body, kptr)), 0)
                    fields.append('%s=%s' % (krepr, _describe_value(frame, vptr)))
            row['fields'] = sorted(fields)
            svptr = soft(lambda: _obj(frame, '[(id)0x%x objectForKey:@"_clSrv"]' % body), 0)
            service = 'other_or_absent'
            if svptr and soft(lambda: _is_kind(frame, svptr, 'NSString'), 0) == 1:
                sv = soft(lambda: _nsstring(frame, svptr), '')
                service = 'rdlink' if 'rdlink' in sv else 'companion' if 'companion' in sv else 'other_or_absent'
            row['service'] = service
        ROWS.append(row)
        emit('relay_message', **row)
    except Exception:
        ERRORS += 1
    return False


def entry_sites(target, frame):
    found, diag = {}, {}
    classes_present, responded, per_channel = [], set(), {}
    for class_name, channel in HOOKS:
        try:
            present = scalar(frame, '(unsigned long long)(void*)objc_getClass("%s")' % class_name)
        except ValueError:
            present = 0
        if not present:
            continue
        classes_present.append(class_name)
        for selector, kind in SEND_SELECTORS.items():
            try:
                answered = scalar(frame, RESPOND_EXPR % (class_name, selector))
            except ValueError:
                answered = 0
            if not answered:
                continue
            responded.add('%s %s' % (class_name, selector))
            try:
                imp = scalar(frame, IMP_EXPR % (class_name, selector))
            except ValueError:
                imp = 0
            if imp and imp not in found:
                found[imp] = {'kind': kind, 'channel': channel}
                per_channel[channel] = per_channel.get(channel, 0) + 1
    diag['classes_present'] = classes_present
    diag['selectors_responded'] = sorted(responded)
    diag['sites_by_channel'] = per_channel
    return found, diag


def attach(target, listener):
    """Attach to the first agent that is already running; otherwise wait for the
    next launch of the first candidate. Returns (process, name, waited)."""
    error = lldb.SBError()
    for name in TARGET_PROCESSES:
        process = target.AttachToProcessWithName(listener, name, False, error)
        if not error.Fail() and process.IsValid():
            return process, name, False
    name = TARGET_PROCESSES[0]
    emit('relay_wait_for_process', name=name, action='start_sidecar_now')
    error = lldb.SBError()
    process = target.AttachToProcessWithName(listener, name, True, error)
    if not error.Fail() and process.IsValid():
        return process, name, True
    return None, name, True


def observe(debugger):
    global START, ERRORS, HITS, PARTIAL
    ROWS.clear(); CONNECTIONS.clear(); SITES.clear(); ERRORS = 0; HITS = 0; PARTIAL = 0
    if debugger.GetNumTargets() != 0:
        emit('relay_capture_failed', reason='existing_debugger_target')
        return
    target = debugger.CreateTarget('')
    process, points = None, []
    debugger.SetAsync(False)
    stage = 'attach'
    try:
        process, name, waited = attach(target, debugger.GetListener())
        if process is None or not process.IsValid():
            emit('relay_capture_failed', reason='attach_failed', settings_changed=False)
            return
        if process.GetState() != lldb.eStateStopped:
            emit('relay_capture_failed', reason='not_stopped', attached_process=name)
            return
        if (target.GetTriple() or '').split('-')[0] not in ('x86_64', 'x86_64h'):
            emit('relay_capture_failed', reason='unsupported_architecture', attached_process=name)
            return
        frame = process.GetSelectedThread().GetSelectedFrame()
        stage = 'foundation_setup'
        foundation_ok, diagnostics = prepare_foundation(debugger, frame)
        if not foundation_ok:
            emit('relay_capture_failed', reason='foundation_import_failed', attached_process=name, **diagnostics)
            return
        stage = 'symbol_lookup'
        sites, site_diag = entry_sites(target, frame)
        SITES.update(sites)
        counts = {kind: sum(1 for s in SITES.values() if s['kind'] == kind)
                  for kind in ('request', 'event')}
        stage = 'symbol_coverage'
        emit('relay_symbol_coverage', attached_process=name, waited_for_launch=waited,
             request_sites=counts['request'], event_sites=counts['event'], **diagnostics, **site_diag)
        if not any(counts.values()):
            emit('relay_capture_failed', reason='no_send_sites', attached_process=name)
            return
        stage = 'breakpoint_setup'
        for address in SITES:
            point = target.BreakpointCreateByAddress(address)
            points.append(point)
            if point.GetNumLocations() != 1:
                emit('relay_capture_failed', reason='entry_breakpoint_incomplete')
                return
            point.SetScriptCallbackFunction(__name__ + '.capture_cb')
        START = time.monotonic()
        debugger.SetAsync(True)
        stage = 'continue'
        if process.Continue().Fail():
            emit('relay_capture_failed', reason='continue_failed')
            return
        emit('relay_capture_ready', window_seconds=WINDOW_SECONDS, attached_process=name,
             action='trigger_or_reconnect_sidecar_once')
        stage = 'observation'
        deadline = time.monotonic() + WINDOW_SECONDS
        while time.monotonic() < deadline:
            if process.GetState() in (lldb.eStateExited, lldb.eStateDetached, lldb.eStateInvalid):
                emit('relay_capture_failed', reason='process_unavailable')
                break
            time.sleep(.2)
    except Exception as error:
        emit('relay_capture_failed', reason='observer_exception',
             stage=stage, error_type=type(error).__name__)
    finally:
        debugger.SetAsync(False)
        detached = process is None or not process.IsValid()
        if process is not None and process.IsValid():
            if process.GetState() in (lldb.eStateRunning, lldb.eStateStepping):
                process.Stop()
            for point in points:
                point.SetEnabled(False)
                target.BreakpointDelete(point.GetID())
            if process.GetState() not in (lldb.eStateExited, lldb.eStateDetached, lldb.eStateInvalid):
                detached = process.Detach().Success()
            else:
                detached = True
        emit('relay_capture_complete', messages=len(ROWS), breakpoint_hits=HITS,
             evaluation_errors=ERRORS, partial_fields=PARTIAL,
             cap_reached=len(ROWS) >= LIMIT, detached=detached,
             trigger_proven=False, raw_values_saved=False)


def __lldb_init_module(debugger, internal_dict):
    observe(debugger)
