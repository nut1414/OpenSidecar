"""LLDB command for the supplied Mac x86_64 CoreUtils layout; no auto-attach."""
import argparse
import json
import re
import shlex


def validate_group(value):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,199}", value):
        raise ValueError("invalid_group")
    return value


def parse_type(value):
    number = int(value, 0)
    if not 0 <= number <= 0xffffffff:
        raise ValueError("invalid_type")
    return number


def read_fields(read_uint, session):
    if session <= 0 or session % 8:
        raise ValueError("invalid_session")
    group_pointer = read_uint(session + 0x2f0, 8)
    type_value = read_uint(session + 0x300, 4)
    if not group_pointer:
        raise ValueError("group_not_configured")
    return group_pointer, type_value


def pairing_query_fields(debugger, command, result, internal_dict):
    import lldb
    try:
        parser = argparse.ArgumentParser(add_help=False)
        parser.add_argument("--session", required=True, type=lambda s: int(s, 0))
        parser.add_argument("--coreutils-uuid", required=True)
        args = parser.parse_args(shlex.split(command))
        target = debugger.GetSelectedTarget()
        process = target.GetProcess()
        if not target.GetTriple().startswith("x86_64-") or target.GetAddressByteSize() != 8:
            raise ValueError("unsupported_architecture")
        if process.GetState() != lldb.eStateStopped:
            raise ValueError("process_not_stopped")
        modules = [m for m in target.modules if m.GetFileSpec().GetFilename() == "CoreUtils"]
        if len(modules) != 1 or modules[0].GetUUIDString().lower() != args.coreutils_uuid.lower():
            raise ValueError("coreutils_uuid_mismatch")

        def read_uint(address, size):
            error = lldb.SBError()
            value = process.ReadUnsignedFromMemory(address, size, error)
            if error.Fail():
                raise ValueError("memory_read_failed")
            return value

        group_pointer, type_value = read_fields(read_uint, args.session)
        options = lldb.SBExpressionOptions()
        options.SetIgnoreBreakpoints(True)
        options.SetUnwindOnError(True)
        options.SetTimeoutInMicroSeconds(2000000)
        # Only the CFString group is messaged. No identity or key access.
        expression = '(const char *)[(id)0x%x UTF8String]' % group_pointer
        value = target.EvaluateExpression(expression, options)
        if value.GetError().Fail():
            raise ValueError("group_read_failed")
        error = lldb.SBError()
        group = process.ReadCStringFromMemory(value.GetValueAsUnsigned(), 201, error)
        if error.Fail():
            raise ValueError("group_read_failed")
        validate_group(group)
        result.AppendMessage(json.dumps({"status": "ok", "access_group": group,
            "type": type_value, "type_hex": hex(type_value),
            "scope": "session_query_fields_only"}))
    except (Exception, SystemExit):
        # Do not echo pointers, expression output, or arbitrary debugger errors.
        result.SetError("pairing_query_fields_failed; check stopped state, UUID and verified C-session pointer")


def __lldb_init_module(debugger, internal_dict):
    debugger.HandleCommand("command script add -f %s.pairing_query_fields pairing-query-fields" % __name__)
