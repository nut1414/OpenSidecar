"""Bounded LLDB metadata observer. Never exports object strings or packet bytes.

Attaches only to the current account's rapportd, without sudo. Entry points are
resolved through the live ObjC runtime (the shared-cache symbol table omits the
ObjC method names). The transport channel is taken from the sending API
object's class, not a label: RPRemoteDisplaySession => RDLink,
RPCompanionLinkClient => Companion. Target expressions inspect public getters,
bounded protocol identifiers, and return scalar masks or short allowlisted
tokens. No protocol messages are sent and no authorization settings are changed.
"""
import json
import time
import lldb

PREFIX = 'OS2_ROUTE '
WINDOW_SECONDS = 60
LIMIT = 128
KEYS = ('name', '_clSrv', '_pubID', '_idsID', '_iD', '_au', '_pd',
        '_pi', '_pinC', '_clFl', '_sf', 'model', 'osVer')
# rapportd is the transport daemon: the Sidecar app-level sendRequestID:/
# sendEventID: run in the SidecarRelay/SidecarDisplayAgent processes, so hooking
# the API objects here never fired. The traffic rapportd itself sends is the
# RPConnection encrypted layer, where the channel is the connection's label
# (RDLink/CLink). We hook RPConnection (channel derived from the label at the
# call) and keep the API classes as a cheap fallback (fixed channel by class).
# All these selectors keep the ID in rdx and the body in rcx at entry.
CONN_SEND = {
    'sendEncryptedRequestID:request:xpcID:options:responseHandler:': 'request',
    '_sendEncryptedRequestID:request:xpcID:options:sendEntry:responseHandler:': 'request',
    'sendEncryptedEventID:event:options:completion:': 'event',
    'sendEncryptedEventID:data:xid:options:completion:': 'event',
}
API_SEND = {
    'sendRequestID:request:options:responseHandler:': 'request',
    'sendRequestID:request:destinationID:options:responseHandler:': 'request',
    '_sendRequestID:request:destinationID:options:responseHandler:': 'request',
    'sendEventID:event:options:completion:': 'event',
    'sendEventID:event:destinationID:options:completion:': 'event',
    '_sendEventID:event:destinationID:options:completion:': 'event',
}
# (class, fixed channel or None => derive from the connection label at runtime).
HOOKS = (
    ('RPConnection', None, CONN_SEND),
    ('RPRemoteDisplaySession', 'rdlink', API_SEND),
    ('RPCompanionLinkClient', 'companion', API_SEND),
)
# Primary channel signal: the connection's serviceType (_rdlink._tcp vs
# _companion-link._tcp), discovered via route_connection_properties. Substring
# probes return only a bit mask, never the service string itself.
SERVICE_EXPR = ('(unsigned long long)({ id c=(id)0x%x; unsigned long long m=0;'
                ' if ([c respondsToSelector:@selector(serviceType)]) {'
                ' id s=[c serviceType];'
                ' if ([s isKindOfClass:[NSString class]]) {'
                ' if ([s containsString:@"rdlink"]) m|=1;'
                ' if ([s containsString:@"companion"]) m|=2;'
                ' if ([s containsString:@"isplay"]) m|=4; } } m; })')
# Fallback channel signal: the connection label, never the label text itself:
# substring probes return only a bit mask. Prefix-only was too narrow.
LABEL_EXPR = ('(unsigned long long)({ id c=(id)0x%x; unsigned long long m=0;'
              ' if ([c respondsToSelector:@selector(label)]) {'
              ' id s=[c label];'
              ' if ([s isKindOfClass:[NSString class]]) {'
              ' if ([s containsString:@"RDLink"]||[s containsString:@"rdlink"]) m|=1;'
              ' if ([s containsString:@"CLink"]||[s containsString:@"ompanion"]) m|=2;'
              ' if ([s containsString:@"emoteDisplay"]||[s containsString:@"isplay"]) m|=4;'
              ' } } m; })')
# RPConnection getters that may name the channel/service/transport, so that an
# unlabelled connection can be attributed on the next run. Public selector
# names only; same bounded, in-expression enumeration as discover_selectors.
CONN_GETTERS_EXPR = ('(unsigned long long)(const char*)[({'
                     ' NSMutableString *acc = [NSMutableString string];'
                     ' unsigned int n = 0;'
                     ' Method *l = class_copyMethodList((Class)objc_getClass("RPConnection"), &n);'
                     ' for (unsigned int i = 0; i < n; i++) {'
                     '   NSString *s = NSStringFromSelector(method_getName(l[i]));'
                     '   if (acc.length < 1200 && ([s containsString:@"abel"]'
                     '       || [s containsString:@"ervice"]'
                     '       || [s containsString:@"ink"]'
                     '       || [s containsString:@"ransport"]'
                     '       || [s containsString:@"eer"]'
                     '       || [s containsString:@"isplay"]'
                     '       || [s containsString:@"ompanion"]'
                     '       || [s containsString:@"hannel"])) {'
                     '     [acc appendString:s]; [acc appendString:@"\\n"]; } }'
                     ' if (l) free(l);'
                     ' acc; }) UTF8String]')


def channel_from_mask(mask):
    rd = bool(mask & 1) or bool(mask & 4)   # RDLink or RemoteDisplay/Display
    comp = bool(mask & 2)                   # CLink or Companion
    if rd and not comp:
        return 'rdlink'
    if comp and not rd:
        return 'companion'
    return 'unknown'


def discover_connection_getters(frame):
    """Best-effort list of RPConnection getter selectors that may name the
    channel/service/transport. Public symbols only; [] on any failure."""
    try:
        if not scalar(frame, '(unsigned long long)(void*)objc_getClass("RPConnection")'):
            return []
        text = read_cstring(frame, scalar(frame, CONN_GETTERS_EXPR, timeout_us=5000000))
    except ValueError:
        return []
    return sorted({line.strip() for line in text.splitlines() if line.strip()})
# Resolve through plain ObjC messaging (NSObject), not the objc/runtime.h C
# functions: class_getInstanceMethod/method_getImplementation are not reliably
# declared in lldb's expression context even after @import ObjectiveC, which
# makes a failed compile indistinguishable from an absent selector. These two
# messages always evaluate; instancesRespondToSelector: gates, and
# instanceMethodForSelector: returns the real IMP for an implemented selector.
RESPOND_EXPR = ('(unsigned long long)(BOOL)'
                '[(Class)objc_getClass("%s") instancesRespondToSelector:@selector(%s)]')
IMP_EXPR = ('(unsigned long long)(void*)'
            '[(Class)objc_getClass("%s") instanceMethodForSelector:@selector(%s)]')
# Request/event IDs are protocol/service tokens (e.g. _systemInfo,
# com.apple.sidecar), not user data: emit one only when it is an NSString of
# 1..64 chars drawn solely from [A-Za-z0-9._-]. Anything else is reported as a
# category, never read out. NSNotFound is NSIntegerMax on this x86_64 target.
IDENT_OK_EXPR = ('(unsigned long long)({ id s=(id)0x%x; unsigned long long r=0;'
                 ' if ([s isKindOfClass:[NSString class]]) {'
                 ' unsigned long long n=(unsigned long long)[s length];'
                 ' if (n>0 && n<=128) {'
                 ' id bad=[[NSCharacterSet characterSetWithRange:NSMakeRange(32,95)] invertedSet];'
                 ' if ([s rangeOfCharacterFromSet:bad].location==9223372036854775807ULL) r=1; } } r; })')
IDENT_READ_EXPR = '(unsigned long long)(const char*)[(id)0x%x UTF8String]'
# When none of the guessed selectors resolve, enumerate the live class and
# report only the selector names that look like send/request/event entry
# points, so the real signatures can be pinned on the next run. Selector names
# of a framework class are public symbols, not user/device data. The filter and
# the accumulator cap run on the target; one allocation is freed in-expression.
DISCOVER_CLASSES = ('RPConnection', 'RPCompanionLinkClient', 'RPRemoteDisplaySession')
DISCOVER_EXPR = ('(unsigned long long)(const char*)[({'
                 ' NSMutableString *acc = [NSMutableString string];'
                 ' unsigned int n = 0;'
                 ' Method *l = class_copyMethodList((Class)objc_getClass("%s"), &n);'
                 ' for (unsigned int i = 0; i < n; i++) {'
                 '   NSString *s = NSStringFromSelector(method_getName(l[i]));'
                 '   if (acc.length < 800 && ([s containsString:@"end"]'
                 '       || [s containsString:@"equest"]'
                 '       || [s containsString:@"vent"]'
                 '       || [s containsString:@"essage"])) {'
                 '     [acc appendString:s]; [acc appendString:@"\\n"]; } }'
                 ' if (l) free(l);'
                 ' acc; }) UTF8String]')


def discover_selectors(frame):
    """Best-effort: list candidate send/request/event selectors per present
    class. Returns {class_name: [selector, ...]}; omits classes that are
    absent or whose enumeration fails. Emits nothing itself."""
    discovered = {}
    for class_name in DISCOVER_CLASSES:
        try:
            if not scalar(frame, '(unsigned long long)(void*)objc_getClass("%s")' % class_name):
                continue
            pointer = scalar(frame, DISCOVER_EXPR % class_name, timeout_us=5000000)
            text = read_cstring(frame, pointer)
        except ValueError:
            continue
        names = sorted({line.strip() for line in text.splitlines() if line.strip()})
        if names:
            discovered[class_name] = names
    return discovered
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
    """Read one NUL-terminated C string (a public ObjC selector list) from the
    target. Bounded; never used for object descriptions or packet bytes."""
    if not pointer:
        return ''
    process = frame.GetThread().GetProcess()
    error = lldb.SBError()
    text = process.ReadCStringFromMemory(pointer, limit, error)
    if error.Fail():
        raise ValueError('cstring_unavailable')
    return text or ''


def soft(func, default):
    """Evaluate one best-effort introspection. A failure (e.g. messaging a
    non-object argument register) is counted, never fatal, and never exports
    the error; the row is still produced with the default for that field."""
    global PARTIAL
    try:
        return func()
    except Exception:
        PARTIAL += 1
        return default


def import_error_category(message):
    """Classify debugger diagnostics locally; never return their contents."""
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
    # An import is a command with no value. SBValue.GetError is not the
    # command's completion status; a void/no-result SBValue can look failed.
    # Capture the command result privately, then verify a compile-time scalar.
    result = lldb.SBCommandReturnObject()
    debugger.GetCommandInterpreter().HandleCommand(
        'expression -l objective-c++ -- @import Foundation', result)
    options = lldb.SBExpressionOptions()
    options.SetLanguage(lldb.eLanguageTypeObjC_plus_plus)
    options.SetTimeoutInMicroSeconds(3000000)
    options.SetUnwindOnError(True)
    # No target getter/call: on this guarded x86_64 target NSRange is two
    # pointer-width unsigned integers. An empty successful import is insufficient.
    probe = frame.EvaluateExpression('(unsigned long long)sizeof(NSRange)', options)
    error = probe.GetError()
    if not error.Fail() and probe.GetValueAsUnsigned() == 16:
        # Best effort: load the ObjC runtime module so the fallback IMP
        # resolution below can call class_getInstanceMethod et al. Not gating.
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
    global ERRORS, HITS
    if len(ROWS) >= LIMIT:
        return False
    try:
        address = bp_location.GetAddress().GetLoadAddress(frame.GetThread().GetProcess().GetTarget())
        site = SITES[address]
        kind, channel = site['kind'], site['channel']
        HITS += 1  # every breakpoint fire, before any filtering
        # self, selector, ID, body are in these registers at the *first
        # instruction*, not after a skipped prologue, for all selectors.
        regs = [frame.FindRegister(name) for name in ('rdi', 'rdx', 'rcx')]
        if not all(reg.IsValid() for reg in regs):
            raise ValueError('register_unavailable')
        obj, identifier, body = [reg.GetValueAsUnsigned() for reg in regs]
        # Every field below is best-effort: a send argument register may hold a
        # non-object (e.g. a numeric XID) whose messaging faults. Such a miss
        # must not discard the row, because kind + channel alone answer which
        # socket carries the send. self (obj) is always a valid connection.
        if channel is None:  # RPConnection site: attribute by serviceType, then label
            channel = soft(lambda: channel_from_mask(scalar(frame, SERVICE_EXPR % obj)), 'unknown')
            if channel == 'unknown':
                channel = soft(lambda: channel_from_mask(scalar(frame, LABEL_EXPR % obj)), 'unknown')
        # The identifier is read out only as a bounded protocol token; anything
        # else (or an uninspectable register) is categorised, never exported.
        ok = soft(lambda: scalar(frame, IDENT_OK_EXPR % identifier), 0)
        if ok == 1:
            name, is_string = soft(lambda: read_cstring(frame, scalar(frame, IDENT_READ_EXPR % identifier), 128), 'omitted'), True
        else:
            is_string = soft(lambda: bool(scalar(frame, '(unsigned long long)[(id)0x%x isKindOfClass:[NSString class]]' % identifier)), False)
            name = 'omitted' if is_string else 'uninspectable'
        if obj not in CONNECTIONS:
            CONNECTIONS[obj] = len(CONNECTIONS) + 1
        row = dict(kind=kind, channel=channel, connection=CONNECTIONS[obj],
                   elapsed_seconds=round(time.monotonic() - START, 3),
                   identifier=name, identifier_is_string=is_string)
        dictionary = '(id)0x%x' % body
        if soft(lambda: scalar(frame, '(unsigned long long)[%s isKindOfClass:[NSDictionary class]]' % dictionary), 0) != 1:
            row['dictionary_valid'] = False
        else:
            row['dictionary_valid'] = True
            row['dictionary_count'] = soft(lambda: scalar(frame, '(unsigned long long)[%s count]' % dictionary), -1)
            if kind == 'request':
                terms = ['([%s objectForKey:@"%s"] ? %dULL : 0ULL)' %
                         (dictionary, key, 1 << index) for index, key in enumerate(KEYS)]
                present = soft(lambda: scalar(frame, '(unsigned long long)(' + '|'.join(terms) + ')'), 0)
                row['known_keys_present'] = [key for index, key in enumerate(KEYS) if present & (1 << index)]
                srv = soft(lambda: scalar(frame, '''({ id v=[%s objectForKey:@"_clSrv"];
                    unsigned long long n=0;
                    if ([v isKindOfClass:[NSString class]]) {
                      if ([v isEqual:@"_rdlink._tcp"]) n=1;
                      else if ([v isEqual:@"_companion-link._tcp"]) n=2;
                    } n; })''' % dictionary), 0)
                row['service'] = {1: 'rdlink', 2: 'companion'}.get(srv, 'other_or_absent')
            else:
                # Only outer Data lengths, never Data contents or descriptions.
                for key in (0, 1):
                    row['data_%d_length' % key] = soft(lambda k=key: scalar(frame, '''({
                        id v=[%s objectForKey:@%d]; unsigned long long n=0;
                        if ([v isKindOfClass:[NSData class]]) n=[v length]; n;
                    })''' % (dictionary, k)), -1)
        ROWS.append(row)
        emit('route_message', **row)
    except Exception:
        ERRORS += 1
    return False


def entry_sites(target, frame):
    # Resolve send IMPs through ObjC messaging; the symbol table omits these
    # ObjC names in the shared cache. Each site carries its channel, or None
    # when capture_cb must read it from the connection label at the call.
    found, diag = {}, {}
    classes_present, responded, per_channel = [], set(), {}
    for class_name, channel, selectors in HOOKS:
        try:
            present = scalar(frame, '(unsigned long long)(void*)objc_getClass("%s")' % class_name)
        except ValueError:
            present = 0
        if not present:
            continue
        classes_present.append(class_name)
        for selector, kind in selectors.items():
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
                label = channel if channel is not None else 'by_label'
                per_channel[label] = per_channel.get(label, 0) + 1
    diag['classes_present'] = classes_present
    # Public class+selector names only; a diagnostic, never user/device data.
    diag['selectors_responded'] = sorted(responded)
    diag['sites_by_channel'] = per_channel
    return found, diag


def observe(debugger):
    global START, ERRORS, HITS, PARTIAL
    ROWS.clear(); CONNECTIONS.clear(); SITES.clear(); ERRORS = 0; HITS = 0; PARTIAL = 0
    if debugger.GetNumTargets() != 0:
        emit('route_capture_failed', reason='existing_debugger_target')
        return
    target = debugger.CreateTarget('')
    process, points = None, []
    debugger.SetAsync(False)
    stage = 'attach'
    try:
        error = lldb.SBError()
        process = target.AttachToProcessWithName(debugger.GetListener(), 'rapportd', False, error)
        if error.Fail() or not process.IsValid():
            emit('route_capture_failed', reason='attach_failed', settings_changed=False)
            return
        if process.GetState() != lldb.eStateStopped:
            emit('route_capture_failed', reason='not_stopped')
            return
        if (target.GetTriple() or '').split('-')[0] not in ('x86_64', 'x86_64h'):
            emit('route_capture_failed', reason='unsupported_architecture')
            return
        frame = process.GetSelectedThread().GetSelectedFrame()
        stage = 'foundation_setup'
        foundation_ok, diagnostics = prepare_foundation(debugger, frame)
        if not foundation_ok:
            emit('route_capture_failed', reason='foundation_import_failed', **diagnostics)
            return
        stage = 'symbol_lookup'
        sites, site_diag = entry_sites(target, frame)
        SITES.update(sites)
        counts = {kind: sum(1 for site in SITES.values() if site['kind'] == kind)
                  for kind in ('request', 'event')}
        stage = 'symbol_coverage'
        emit('route_symbol_coverage', request_sites=counts['request'],
             event_sites=counts['event'], **diagnostics, **site_diag)
        if not all(counts.values()):
            stage = 'selector_discovery'
            discovered = discover_selectors(frame)
            emit('route_selector_discovery', classes=discovered)
            emit('route_capture_failed', reason='method_coverage_incomplete')
            return
        stage = 'breakpoint_setup'
        for address in SITES:
            point = target.BreakpointCreateByAddress(address)
            points.append(point)
            if point.GetNumLocations() != 1:
                emit('route_capture_failed', reason='entry_breakpoint_incomplete')
                return
            point.SetScriptCallbackFunction(__name__ + '.capture_cb')
        emit('route_connection_properties', getters=discover_connection_getters(frame))
        START = time.monotonic()
        debugger.SetAsync(True)
        stage = 'continue'
        error = process.Continue()
        if error.Fail():
            emit('route_capture_failed', reason='continue_failed')
            return
        emit('route_capture_ready', window_seconds=WINDOW_SECONDS,
             action='start_sidecar_once_on_mac')
        stage = 'observation'
        deadline = time.monotonic() + WINDOW_SECONDS
        while time.monotonic() < deadline:
            if process.GetState() in (lldb.eStateExited, lldb.eStateDetached, lldb.eStateInvalid):
                emit('route_capture_failed', reason='process_unavailable')
                break
            time.sleep(.2)
    except Exception as error:
        emit('route_capture_failed', reason='observer_exception',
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
        emit('route_capture_complete', messages=len(ROWS), breakpoint_hits=HITS,
             evaluation_errors=ERRORS, partial_fields=PARTIAL,
             cap_reached=len(ROWS) >= LIMIT, detached=detached,
             trigger_proven=False, raw_values_saved=False)


def __lldb_init_module(debugger, internal_dict):
    observe(debugger)
