"""Gentle LLDB capture of the FIRST few Sidecar session-start event payloads.

Attaches to the Sidecar relay agent, hooks only the event-send selectors,
and for events whose id is exactly "com.apple.sidecar" dumps the NSData values
at the event dictionary's keys as hex (bounded), plus the id and the channel.
After a small number of such events it signals completion so the observer
detaches at once, keeping the real-time session disruption minimal. Only the
targeted control events are read; nothing else is messaged beyond the id check.
No protocol messages are sent and no settings are changed.
"""
import json
import time
import lldb

PREFIX = 'OS2_BYTES '
WINDOW_SECONDS = 180
LIMIT = 24
MAX_TARGETS = 24
MAX_DATA = 1024                      # hex at most this many bytes per value
TARGET_ID = 'com.apple.sidecar'
TARGET_PROCESSES = ('SidecarRelay', 'SidecarDisplayAgent')
# Event-send selectors only (fewer breakpoints than the full set).
HOOKS = (
    ('RPRemoteDisplaySession', 'rdlink'),
    ('RPCompanionLinkClient', 'companion'),
)
EVENT_SELECTORS = (
    'sendEventID:event:options:completion:',
    'sendEventID:event:destinationID:options:completion:',
    '_sendEventID:event:destinationID:options:completion:',
)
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
TARGETS = 0
DONE = False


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


def soft(func, default):
    global PARTIAL
    try:
        return func()
    except Exception:
        PARTIAL += 1
        return default


def _is_kind(frame, ptr, cls):
    return scalar(frame, '(unsigned long long)[(id)0x%x isKindOfClass:[%s class]]' % (ptr, cls))


def _msg_uint(frame, ptr, selector):
    return scalar(frame, '(unsigned long long)[(id)0x%x %s]' % (ptr, selector))


def _obj(frame, send):
    return scalar(frame, '(unsigned long long)(void*)' + send)


def read_bytes(frame, pointer, n):
    if not pointer or n <= 0:
        return b''
    process = frame.GetThread().GetProcess()
    error = lldb.SBError()
    data = process.ReadMemory(pointer, n, error)
    if error.Fail():
        raise ValueError('mem_unavailable')
    return bytes(data) if data is not None else b''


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


def dump_value(frame, vptr):
    """For an NSData value, 'd<len>:<hex>' (bounded); other types as a tag."""
    if not vptr:
        return '?'
    if soft(lambda: _is_kind(frame, vptr, 'NSData'), 0) == 1:
        n = soft(lambda: _msg_uint(frame, vptr, 'length'), 0)
        take = min(n, MAX_DATA)
        bptr = soft(lambda: _obj(frame, '[(id)0x%x bytes]' % vptr), 0)
        raw = soft(lambda: read_bytes(frame, bptr, take), b'')
        return 'd%d:%s' % (n, raw.hex())
    for cls, code, sel in (('NSNumber', 'n', 'unsignedLongLongValue'),
                           ('NSString', 's', 'length'),
                           ('NSDictionary', 'D', 'count'),
                           ('NSArray', 'A', 'count')):
        if soft(lambda cls=cls: _is_kind(frame, vptr, cls), 0) == 1:
            return code + str(soft(lambda sel=sel: _msg_uint(frame, vptr, sel), 0))
    return '?'


def capture_cb(frame, bp_location, internal_dict):
    global ERRORS, HITS, PARTIAL, TARGETS, DONE
    if DONE or len(ROWS) >= LIMIT:
        return False
    try:
        address = bp_location.GetAddress().GetLoadAddress(frame.GetThread().GetProcess().GetTarget())
        site = SITES[address]
        channel = site['channel']
        HITS += 1
        regs = [frame.FindRegister(name) for name in ('rdi', 'rdx', 'rcx')]
        if not all(reg.IsValid() for reg in regs):
            raise ValueError('register_unavailable')
        obj, identifier, body = [reg.GetValueAsUnsigned() for reg in regs]
        # Only the targeted control event is read (one string compare).
        if soft(lambda: scalar(frame, '(unsigned long long)[(id)0x%x isEqualToString:@"%s"]'
                               % (identifier, TARGET_ID)), 0) != 1:
            return False
        if obj not in CONNECTIONS:
            CONNECTIONS[obj] = len(CONNECTIONS) + 1
        row = dict(channel=channel, connection=CONNECTIONS[obj],
                   elapsed_seconds=round(time.monotonic() - START, 3), identifier=TARGET_ID)
        fields = []
        if soft(lambda: _is_kind(frame, body, 'NSDictionary'), 0) == 1:
            row['dictionary_valid'] = True
            count = soft(lambda: _msg_uint(frame, body, 'count'), 0)
            row['dictionary_count'] = count
            keys_ptr = soft(lambda: _obj(frame, '[(id)0x%x allKeys]' % body), 0)
            if keys_ptr and 0 < count <= 32:
                kcount = soft(lambda: _msg_uint(frame, keys_ptr, 'count'), 0)
                for i in range(min(count, kcount)):
                    kptr = soft(lambda i=i: _obj(frame, '[(id)0x%x objectAtIndex:%d]' % (keys_ptr, i)), 0)
                    if not kptr:
                        continue
                    if soft(lambda: _is_kind(frame, kptr, 'NSNumber'), 0) == 1:
                        krepr = '#%d' % soft(lambda: _msg_uint(frame, kptr, 'unsignedLongLongValue'), 0)
                    else:
                        krepr = '?'
                    vptr = soft(lambda: _obj(frame, '[(id)0x%x objectForKey:(id)0x%x]' % (body, kptr)), 0)
                    fields.append('%s=%s' % (krepr, dump_value(frame, vptr)))
        else:
            row['dictionary_valid'] = False
        row['fields'] = sorted(fields)
        ROWS.append(row)
        emit('bytes_message', **row)
        TARGETS += 1
        if TARGETS >= MAX_TARGETS:
            DONE = True   # observer loop will detach promptly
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
        for selector in EVENT_SELECTORS:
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
                found[imp] = {'channel': channel}
                per_channel[channel] = per_channel.get(channel, 0) + 1
    diag['classes_present'] = classes_present
    diag['selectors_responded'] = sorted(responded)
    diag['sites_by_channel'] = per_channel
    return found, diag


def attach(target, listener):
    error = lldb.SBError()
    for name in TARGET_PROCESSES:
        process = target.AttachToProcessWithName(listener, name, False, error)
        if not error.Fail() and process.IsValid():
            return process, name, False
    name = TARGET_PROCESSES[0]
    emit('bytes_wait_for_process', name=name, action='start_sidecar_now')
    error = lldb.SBError()
    process = target.AttachToProcessWithName(listener, name, True, error)
    if not error.Fail() and process.IsValid():
        return process, name, True
    return None, name, True


def observe(debugger):
    global START, ERRORS, HITS, PARTIAL, TARGETS, DONE
    ROWS.clear(); CONNECTIONS.clear(); SITES.clear()
    ERRORS = 0; HITS = 0; PARTIAL = 0; TARGETS = 0; DONE = False
    if debugger.GetNumTargets() != 0:
        emit('bytes_capture_failed', reason='existing_debugger_target')
        return
    target = debugger.CreateTarget('')
    process, points = None, []
    debugger.SetAsync(False)
    stage = 'attach'
    try:
        process, name, waited = attach(target, debugger.GetListener())
        if process is None or not process.IsValid():
            emit('bytes_capture_failed', reason='attach_failed', settings_changed=False)
            return
        if process.GetState() != lldb.eStateStopped:
            emit('bytes_capture_failed', reason='not_stopped', attached_process=name)
            return
        if (target.GetTriple() or '').split('-')[0] not in ('x86_64', 'x86_64h'):
            emit('bytes_capture_failed', reason='unsupported_architecture', attached_process=name)
            return
        frame = process.GetSelectedThread().GetSelectedFrame()
        stage = 'foundation_setup'
        foundation_ok, diagnostics = prepare_foundation(debugger, frame)
        if not foundation_ok:
            emit('bytes_capture_failed', reason='foundation_import_failed', attached_process=name, **diagnostics)
            return
        stage = 'symbol_lookup'
        sites, site_diag = entry_sites(target, frame)
        SITES.update(sites)
        stage = 'symbol_coverage'
        emit('bytes_symbol_coverage', attached_process=name, waited_for_launch=waited,
             event_sites=len(SITES), **diagnostics, **site_diag)
        if not SITES:
            emit('bytes_capture_failed', reason='no_event_sites', attached_process=name)
            return
        stage = 'breakpoint_setup'
        for address in SITES:
            point = target.BreakpointCreateByAddress(address)
            points.append(point)
            if point.GetNumLocations() != 1:
                emit('bytes_capture_failed', reason='entry_breakpoint_incomplete')
                return
            point.SetScriptCallbackFunction(__name__ + '.capture_cb')
        START = time.monotonic()
        debugger.SetAsync(True)
        stage = 'continue'
        if process.Continue().Fail():
            emit('bytes_capture_failed', reason='continue_failed')
            return
        emit('bytes_capture_ready', window_seconds=WINDOW_SECONDS, attached_process=name,
             max_targets=MAX_TARGETS, action='connect_sidecar_once')
        stage = 'observation'
        deadline = time.monotonic() + WINDOW_SECONDS
        while time.monotonic() < deadline and not DONE:
            if process.GetState() in (lldb.eStateExited, lldb.eStateDetached, lldb.eStateInvalid):
                emit('bytes_capture_failed', reason='process_unavailable')
                break
            time.sleep(.15)
    except Exception as error:
        emit('bytes_capture_failed', reason='observer_exception',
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
        emit('bytes_capture_complete', messages=len(ROWS), breakpoint_hits=HITS,
             targets=TARGETS, reached_target_cap=DONE, evaluation_errors=ERRORS,
             partial_fields=PARTIAL, detached=detached, raw_values_saved=False)


def __lldb_init_module(debugger, internal_dict):
    observe(debugger)
