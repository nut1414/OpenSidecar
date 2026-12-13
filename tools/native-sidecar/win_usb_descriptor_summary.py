"""Emit an aggregate-only summary of the attached target's USB descriptors.

The target device instance ID is read from stdin and is never emitted. Only
standard GET_DESCRIPTOR requests are issued, and descriptor bytes remain in
memory. No USB string descriptors are requested.
"""
import collections
import ctypes
import json
import re
import struct
import sys
from ctypes import wintypes


if sys.platform != 'win32':
    raise SystemExit('Windows only')

cfgmgr = ctypes.WinDLL('cfgmgr32')
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
cfgmgr.CM_Locate_DevNodeW.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.LPCWSTR, wintypes.ULONG]
cfgmgr.CM_Locate_DevNodeW.restype = wintypes.ULONG
cfgmgr.CM_Get_Device_Interface_List_SizeW.argtypes = [ctypes.POINTER(wintypes.ULONG), ctypes.c_void_p, wintypes.LPCWSTR, wintypes.ULONG]
cfgmgr.CM_Get_Device_Interface_List_SizeW.restype = wintypes.ULONG
cfgmgr.CM_Get_Device_Interface_ListW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.ULONG, wintypes.ULONG]
cfgmgr.CM_Get_Device_Interface_ListW.restype = wintypes.ULONG
kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
kernel32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
kernel32.DeviceIoControl.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL

IOCTL_GET_DESCRIPTOR = 0x220410
GUID_DEVINTERFACE_USB_HUB = '{f18a0e88-c30c-11d0-8815-00a0c906bed8}'
DESCRIPTOR_SOURCE = 'windows_standard_get_descriptor'
DEVPKEY_Device_Parent = ('{4340a6c5-93fa-4706-972c-7b648008a5a7}', 8)
DEVPKEY_Device_Address = ('{a45c254e-df1c-4efd-8020-67d146a850e0}', 30)
failure_stage = 'input'


class GUID(ctypes.Structure):
    _fields_ = [('a', ctypes.c_uint32), ('b', ctypes.c_uint16),
                ('c', ctypes.c_uint16), ('d', ctypes.c_ubyte * 8)]

    @classmethod
    def parse(cls, text):
        h = text.strip('{}').replace('-', '')
        return cls(int(h[:8], 16), int(h[8:12], 16), int(h[12:16], 16),
                   (ctypes.c_ubyte * 8)(*bytes.fromhex(h[16:])))


class DEVPROPKEY(ctypes.Structure):
    _fields_ = [('fmtid', GUID), ('pid', ctypes.c_uint32)]


cfgmgr.CM_Get_DevNode_PropertyW.argtypes = [wintypes.DWORD, ctypes.POINTER(DEVPROPKEY), ctypes.POINTER(wintypes.ULONG), ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG), wintypes.ULONG]
cfgmgr.CM_Get_DevNode_PropertyW.restype = wintypes.ULONG


def devnode(instance):
    node = wintypes.DWORD()
    if cfgmgr.CM_Locate_DevNodeW(ctypes.byref(node), instance, 0):
        raise ValueError
    return node


def prop(instance, key):
    k = DEVPROPKEY(GUID.parse(key[0]), key[1])
    kind, size = wintypes.ULONG(), wintypes.ULONG(0)
    node = devnode(instance)
    cfgmgr.CM_Get_DevNode_PropertyW(node, ctypes.byref(k), ctypes.byref(kind),
                                    None, ctypes.byref(size), 0)
    if not size.value or size.value > 65536:
        raise ValueError
    buf = ctypes.create_string_buffer(size.value)
    if cfgmgr.CM_Get_DevNode_PropertyW(node, ctypes.byref(k), ctypes.byref(kind),
                                       buf, ctypes.byref(size), 0):
        raise ValueError
    if kind.value == 0x12:
        return buf.raw.decode('utf-16-le').rstrip('\0')
    # For a USB device, DEVPKEY_Device_Address follows the bus-specific
    # DEVICE_CAPABILITIES.Address semantics: it is the USB port number used
    # as the hub ConnectionIndex, not USB_NODE_CONNECTION_INFORMATION_EX's
    # separately assigned DeviceAddress. Windows versions/providers can
    # report either signed or unsigned DEVPROP type; validate its port range
    # below rather than rejecting a valid UINT32.
    if kind.value not in (0x06, 0x07) or size.value != 4:  # INT32 / UINT32
        raise ValueError
    address = struct.unpack('<i' if kind.value == 0x06 else '<I', buf.raw)[0]
    if address <= 0 or address > 255:
        raise ValueError
    return address


def hub_path(hub_instance):
    guid, size = GUID.parse(GUID_DEVINTERFACE_USB_HUB), wintypes.ULONG()
    if cfgmgr.CM_Get_Device_Interface_List_SizeW(ctypes.byref(size),
                                                  ctypes.byref(guid), hub_instance, 0):
        raise ValueError
    if not size.value or size.value > 32768:
        raise ValueError
    buf = ctypes.create_unicode_buffer(size.value)
    if cfgmgr.CM_Get_Device_Interface_ListW(ctypes.byref(guid), hub_instance,
                                            buf, size.value, 0):
        raise ValueError
    path = buf.value
    if not path:
        raise ValueError
    return path


def get_descriptor(handle, port, dtype, index, length):
    global failure_stage
    if not 0 < length <= 4096:
        raise ValueError
    request = struct.pack('<IBBHHH', port, 0x80, 6,
                          (dtype << 8) | index, 0, length) + bytes(length)
    out = ctypes.create_string_buffer(request, len(request))
    returned = wintypes.DWORD()
    failure_stage = 'descriptor_ioctl'
    if not kernel32.DeviceIoControl(handle, IOCTL_GET_DESCRIPTOR, out, len(request),
                                    out, len(request), ctypes.byref(returned), None):
        raise ValueError
    failure_stage = 'parse_descriptor'
    if returned.value < 12:
        raise ValueError
    n = returned.value - 12
    if n < 2 or n > length:
        raise ValueError
    data = bytes(out.raw[12:returned.value])
    if data[0] < 2 or data[0] > len(data) or data[1] != dtype:
        raise ValueError
    return data


def _observed(value):
    return {'value': value, 'source': DESCRIPTOR_SOURCE}


def _field_value(record, name):
    field = record.get(name) if isinstance(record, dict) else None
    return field.get('value') if isinstance(field, dict) else None


def _record_kind(record):
    """Descriptor kinds are schema labels, not source-wrapped observations."""
    return record.get('kind') if isinstance(record, dict) else None


def _project_ncm_functions(configuration):
    """Join parsed CDC descriptors into config-scoped NCM shape summaries."""
    interfaces = {}
    for interface in configuration['interfaces']:
        number = _field_value(interface, 'interface_number')
        alternate = _field_value(interface, 'alternate_setting')
        if number is None or alternate is None:
            continue
        interfaces[(number, alternate)] = interface

    descriptors = configuration['class_specific_descriptors']
    unions = [item for item in descriptors if _record_kind(item) == 'cdc_union']
    functions = []
    for union in unions:
        control = _field_value(union, 'master_interface')
        slaves = [item.get('value') if isinstance(item, dict) else None
                  for item in union.get('slave_interfaces', [])]
        ncm = [item for item in descriptors
               if _field_value(item, 'interface_number') == control and
               _record_kind(item) == 'cdc_ncm']
        ethernet = [item for item in descriptors
                    if _field_value(item, 'interface_number') == control and
                    _record_kind(item) == 'cdc_ethernet']
        control_alt0 = interfaces.get((control, 0))
        control_class = (
            _field_value(control_alt0, 'class_code'),
            _field_value(control_alt0, 'subclass_code'),
            _field_value(control_alt0, 'protocol_code'))
        data_number = slaves[0] if len(slaves) == 1 else None
        data_alt0 = interfaces.get((data_number, 0)) if data_number is not None else None
        data_alt1 = interfaces.get((data_number, 1)) if data_number is not None else None
        data_class0 = (
            _field_value(data_alt0, 'class_code'),
            _field_value(data_alt0, 'subclass_code'),
            _field_value(data_alt0, 'protocol_code'))
        data_class1 = (
            _field_value(data_alt1, 'class_code'),
            _field_value(data_alt1, 'subclass_code'),
            _field_value(data_alt1, 'protocol_code'))
        endpoints = data_alt1.get('endpoints', []) if data_alt1 else []
        endpoint_types = [_field_value(endpoint, 'transfer_type') for endpoint in endpoints]
        endpoint_directions = sorted(_field_value(endpoint, 'direction') for endpoint in endpoints)
        endpoint_shape_valid = all(
            _field_value(endpoint, 'endpoint_number_nonzero') is True and
            _field_value(endpoint, 'endpoint_address_reserved_bits_clear') is True and
            _field_value(endpoint, 'bulk_attributes_valid') is True and
            _field_value(endpoint, 'max_packet_size_nonzero') is True and
            _field_value(endpoint, 'bulk_packet_field_valid') is True
            for endpoint in endpoints)
        max_segment = _field_value(ethernet[0], 'max_segment_size') if len(ethernet) == 1 else None
        configuration_value = _field_value(configuration, 'configuration_value')
        shape_matches = (
            configuration_value not in (None, 0) and control is not None and
            control_class == (0x02, 0x0d, 0x00) and
            len([item for item in unions
                 if _field_value(item, 'master_interface') == control]) == 1 and
            len(ncm) == 1 and len(ethernet) == 1 and len(slaves) == 1 and
            data_number is not None and data_number != control and
            data_class0[0:2] == (0x0a, 0x00) and data_class0[2] in (0, 1) and
            data_class1 == data_class0 and
            _field_value(data_alt0, 'endpoint_count') == 0 and
            _field_value(data_alt1, 'endpoint_count') == 2 and
            len(endpoints) == 2 and endpoint_types == ['bulk', 'bulk'] and
            endpoint_directions == ['in', 'out'] and
            endpoint_shape_valid and
            max_segment is not None and max_segment >= 1514)
        functions.append({
            'configuration_value': _observed(configuration_value),
            'control_interface_number': _observed(control),
            'data_interface_number': _observed(data_number),
            'ncm_version_bcd': _observed(_field_value(ncm[0], 'ncm_version_bcd') if len(ncm) == 1 else None),
            'network_capabilities': _observed(_field_value(ncm[0], 'network_capabilities') if len(ncm) == 1 else None),
            'max_segment_size': _observed(max_segment),
            'ncm_function_shape': {'value': shape_matches, 'source': 'inference'},
            'classification': {'value': 'local_descriptor_shape_only' if shape_matches
                               else 'union_relation_not_validated_as_ncm_function',
                               'source': 'inference'},
            'validation_scope': {'value': 'local_union_control_and_data_interface_shape',
                                 'source': 'inference'},
        })
    return functions


def parse_configuration(data, counts, descriptor_index):
    if len(data) < 9 or data[0] != 9 or data[1] != 2:
        raise ValueError
    if data[5] == 0:
        raise ValueError
    total = struct.unpack_from('<H', data, 2)[0]
    if total != len(data) or total < 9:
        raise ValueError
    counts['configurations'] += 1
    counts['configuration_interface_declarations'] += data[4]
    normalized = {
        'descriptor_index': _observed(descriptor_index),
        'configuration_value': _observed(data[5]),
        'total_length_bytes': _observed(total),
        'declared_interface_count': _observed(data[4]),
        'configuration_attributes': _observed(data[7]),
        'max_power_ma': _observed(data[8] * 2),
        'interfaces': [],
        'iad_ranges': [],
        'class_specific_descriptors': [],
    }
    pos = 0
    seen_alts = set()
    current_interface = None
    while pos < total:
        if pos + 2 > total:
            raise ValueError
        length, dtype = data[pos], data[pos + 1]
        if length < 2 or pos + length > total:
            raise ValueError
        d = data[pos:pos + length]
        if dtype == 2:  # A configuration descriptor is only valid at offset 0.
            if pos != 0:
                raise ValueError
        elif dtype == 4:  # INTERFACE
            if length != 9:
                raise ValueError
            number, alt, ep_count, cls, sub, proto = d[2:8]
            if (number, alt) in seen_alts:
                raise ValueError
            seen_alts.add((number, alt))
            counts['interface_descriptors'] += 1
            counts['endpoint_descriptors_expected'] += ep_count
            counts['interface_classes'][f'{cls:02X}/{sub:02X}/{proto:02X}'] += 1
            current_interface = {
                'configuration_value': _observed(data[5]),
                'interface_number': _observed(number),
                'alternate_setting': _observed(alt),
                'class_code': _observed(cls),
                'subclass_code': _observed(sub),
                'protocol_code': _observed(proto),
                'endpoint_count': _observed(ep_count),
                'endpoints': [],
            }
            normalized['interfaces'].append(current_interface)
        elif dtype == 5:  # ENDPOINT
            if length < 7:
                raise ValueError
            counts['endpoint_descriptors'] += 1
            if current_interface is None:
                raise ValueError
            endpoint_number = len(current_interface['endpoints']) + 1
            endpoint_attributes = d[3]
            packet_field = struct.unpack_from('<H', d, 4)[0]
            transfer_type = endpoint_attributes & 0x03
            transfer_names = {0: 'control', 1: 'isochronous',
                              2: 'bulk', 3: 'interrupt'}
            current_interface['endpoints'].append({
                'configuration_value': _observed(data[5]),
                'interface_number': _observed(current_interface['interface_number']['value']),
                'alternate_setting': _observed(current_interface['alternate_setting']['value']),
                'ordinal': _observed(endpoint_number),
                'endpoint_address': _observed(d[2]),
                'endpoint_attributes': _observed(endpoint_attributes),
                'direction': _observed('in' if d[2] & 0x80 else 'out'),
                'transfer_type': _observed(transfer_names[transfer_type]),
                'max_packet_size': _observed(packet_field & 0x07ff),
                'additional_transaction_bits': _observed((packet_field >> 11) & 0x03),
                'endpoint_number_nonzero': {'value': (d[2] & 0x0f) != 0, 'source': 'inference'},
                'endpoint_address_reserved_bits_clear': {'value': (d[2] & 0x70) == 0, 'source': 'inference'},
                'bulk_attributes_valid': {'value': endpoint_attributes == 0x02, 'source': 'inference'},
                'max_packet_size_nonzero': {
                    'value': (packet_field & 0x07ff) != 0, 'source': 'inference'},
                'bulk_packet_field_valid': {
                    'value': ((packet_field & 0x07ff) != 0 and
                              (packet_field & 0xf800) == 0),
                    'source': 'inference'},
                'interval': _observed(d[6]),
            })
        elif dtype == 11:  # INTERFACE_ASSOCIATION
            if length != 8 or d[3] == 0 or d[2] + d[3] > 256:
                raise ValueError
            current_interface = None
            counts['iad_descriptors'] += 1
            counts['iad_interface_range_lengths'][str(d[3])] += 1
            counts['iad_interfaces_covered'] += d[3]
            normalized['iad_ranges'].append({
                'first_interface': _observed(d[2]),
                'interface_count': _observed(d[3]),
                'class_code': _observed(d[4]),
                'subclass_code': _observed(d[5]),
                'protocol_code': _observed(d[6]),
            })
        elif dtype == 0x24:  # CS_INTERFACE: subtype byte is mandatory.
            if length < 3 or current_interface is None:
                raise ValueError
            subtype = d[2]
            counts['cs_interface_descriptors'] += 1
            counts['cs_interface_subtypes'][f'{subtype:02X}'] += 1
            interface_class = current_interface['class_code']['value'] if current_interface else None
            interface_subclass = current_interface['subclass_code']['value'] if current_interface else None
            interface_protocol = current_interface['protocol_code']['value'] if current_interface else None
            audio_subtypes = (
                {0x01: 'audio_control_header', 0x02: 'audio_input_terminal',
                 0x03: 'audio_output_terminal'}
                if (interface_class, interface_subclass) == (0x01, 0x01) else
                {0x01: 'audio_streaming_general', 0x02: 'audio_streaming_format_type',
                 0x03: 'audio_streaming_format_specific'}
                if (interface_class, interface_subclass) == (0x01, 0x02) else {}
            )
            class_specific = {
                'interface_number': _observed(current_interface['interface_number']['value'])
                if current_interface is not None else _observed(None),
                'alternate_setting': _observed(current_interface['alternate_setting']['value'])
                if current_interface is not None else _observed(None),
                'descriptor_length': _observed(length),
                'interface_class_tuple': _observed(
                    f'{interface_class:02X}/{interface_subclass:02X}/{interface_protocol:02X}'
                    if current_interface is not None else None
                ),
            }
            if subtype in audio_subtypes:
                counts['known_cs_interface_descriptors'] += 1
                class_specific.update({
                    'kind': 'usb_audio_class_specific_interface',
                    'subtype_name': _observed(audio_subtypes[subtype]),
                })
            elif subtype == 0x1A:
                counts['known_cs_interface_descriptors'] += 1
                if (length != 6 or interface_class != 0x02 or
                        _field_value(current_interface, 'alternate_setting') != 0):
                    raise ValueError
                if any(_field_value(item, 'interface_number') ==
                       _field_value(current_interface, 'interface_number') and
                       _record_kind(item) == 'cdc_ncm'
                       for item in normalized['class_specific_descriptors']):
                    raise ValueError
                counts['cdc_ncm_functional_descriptors'] += 1
                class_specific.update({
                    'kind': 'cdc_ncm',
                    'ncm_version_bcd': _observed(struct.unpack_from('<H', d, 3)[0]),
                    'network_capabilities': _observed(d[5]),
                })
            elif subtype == 0x06:  # Union: master + one or more slaves
                counts['known_cs_interface_descriptors'] += 1
                master = _field_value(current_interface, 'interface_number')
                if (length < 5 or interface_class != 0x02 or
                        _field_value(current_interface, 'alternate_setting') != 0 or
                        d[3] != master):
                    raise ValueError
                prior_unions = [item for item in normalized['class_specific_descriptors']
                                if _record_kind(item) == 'cdc_union']
                if any(_field_value(item, 'master_interface') == master or
                       any(slave.get('value') in d[4:]
                           for slave in item.get('slave_interfaces', []))
                       for item in prior_unions):
                    raise ValueError
                if len(set(d[4:])) != len(d[4:]) or master in d[4:]:
                    raise ValueError
                slave_count = length - 4
                counts['cdc_union_descriptors'] += 1
                counts['cdc_union_slave_relations'] += slave_count
                counts['cdc_union_slave_count_distribution'][str(slave_count)] += 1
                class_specific.update({
                    'kind': 'cdc_union',
                    'master_interface': _observed(d[3]),
                    'slave_interfaces': [_observed(number) for number in d[4:]],
                })
            elif subtype == 0x00:  # CDC Header functional descriptor
                counts['known_cs_interface_descriptors'] += 1
                if length < 5:
                    raise ValueError
                class_specific.update({
                    'kind': 'cdc_header',
                    'cdc_version_bcd': _observed(struct.unpack_from('<H', d, 3)[0]),
                })
            elif subtype == 0x0F:  # CDC Ethernet Networking functional descriptor
                counts['known_cs_interface_descriptors'] += 1
                if (length != 13 or interface_class != 0x02 or
                        _field_value(current_interface, 'alternate_setting') != 0):
                    raise ValueError
                if any(_field_value(item, 'interface_number') ==
                       _field_value(current_interface, 'interface_number') and
                       _record_kind(item) == 'cdc_ethernet'
                       for item in normalized['class_specific_descriptors']):
                    raise ValueError
                class_specific.update({
                    'kind': 'cdc_ethernet',
                    'statistics_capabilities': _observed(struct.unpack_from('<I', d, 4)[0]),
                    'max_segment_size': _observed(struct.unpack_from('<H', d, 8)[0]),
                    'multicast_filter_count': _observed(struct.unpack_from('<H', d, 10)[0]),
                    'power_filter_count': _observed(d[12]),
                })
            else:
                counts['unknown_cs_interface_descriptors'] += 1
                class_specific.update({
                    'kind': 'unknown_cs_interface',
                })
            if class_specific is not None:
                class_specific['subtype'] = _observed(subtype)
                normalized['class_specific_descriptors'].append(class_specific)
        pos += length
    if pos != total:
        raise ValueError
    actual_interface_numbers = {number for number, _ in seen_alts}
    if len(actual_interface_numbers) != data[4]:
        raise ValueError
    for interface in normalized['interfaces']:
        if interface['endpoint_count']['value'] != len(interface['endpoints']):
            raise ValueError
    counts['alternate_settings'] += len(seen_alts)
    counts['interfaces'] += len(actual_interface_numbers)
    normalized['ncm_function_candidates'] = _project_ncm_functions(normalized)
    return normalized


def run(instance, include_normalized=False):
    global failure_stage
    if not re.fullmatch(r'USB\\VID_05AC&PID_12AB\\[^\\\r\n]+', instance, re.I):
        raise ValueError
    failure_stage = 'read_address_property'
    port = prop(instance, DEVPKEY_Device_Address)
    failure_stage = 'read_parent_property'
    parent = prop(instance, DEVPKEY_Device_Parent)
    failure_stage = 'resolve_hub_interface'
    path = hub_path(parent)
    failure_stage = 'open_hub'
    handle = kernel32.CreateFileW(path, 0, 3, None, 3, 0, None)
    if handle is None or handle == wintypes.HANDLE(-1).value:
        raise ValueError
    counts = {
        'configurations': 0,
        'configuration_interface_declarations': 0,
        'interfaces': 0,
        'interface_descriptors': 0,
        'alternate_settings': 0,
        'endpoint_descriptors': 0,
        'endpoint_descriptors_expected': 0,
        'interface_classes': collections.Counter(),
        'cdc_ncm_functional_descriptors': 0,
        'cdc_union_descriptors': 0,
        'cs_interface_descriptors': 0,
        'known_cs_interface_descriptors': 0,
        'unknown_cs_interface_descriptors': 0,
        'cs_interface_subtypes': collections.Counter(),
        'cdc_union_slave_relations': 0,
        'cdc_union_slave_count_distribution': collections.Counter(),
        'iad_descriptors': 0,
        'iad_interfaces_covered': 0,
        'iad_interface_range_lengths': collections.Counter(),
    }
    try:
        failure_stage = 'parse_descriptor'
        device = get_descriptor(handle, port, 1, 0, 18)
        if len(device) != 18 or device[0] != 18 or device[1] != 1:
            raise ValueError
        # The PnP address/parent lookup and hub request are not atomic. Confirm
        # that this port still returns the target vendor/product before using
        # any configuration bytes (the instance-path selector alone is stale
        # if the device detaches or the port is reused).
        failure_stage = 'validate_device_identity'
        if struct.unpack_from('<HH', device, 8) != (0x05AC, 0x12AB):
            raise ValueError
        config_count = device[17]
        if not 1 <= config_count <= 8:
            raise ValueError
        normalized_configurations = []
        # Configuration values are nonzero selectors and must be unique;
        # reject malformed descriptor trees instead of emitting a complete
        # summary whose configuration joins would be ambiguous.
        configuration_values = set()
        for index in range(config_count):
            failure_stage = 'parse_descriptor'
            head = get_descriptor(handle, port, 2, index, 9)
            if len(head) != 9 or head[0] != 9 or head[1] != 2:
                raise ValueError
            total = struct.unpack_from('<H', head, 2)[0]
            failure_stage = 'parse_descriptor'
            full = get_descriptor(handle, port, 2, index, total)
            if (len(full) < 9 or full[2:4] != head[2:4] or
                    full[5] != head[5] or full[5] == 0 or
                    full[5] in configuration_values):
                raise ValueError
            configuration_values.add(full[5])
            failure_stage = 'parse_configuration'
            normalized = parse_configuration(full, counts, index)
            if include_normalized:
                normalized_configurations.append(normalized)
        # Recheck the resolved PnP target after the descriptor walk. This
        # narrows address/parent reuse races without exposing either value.
        failure_stage = 'recheck_target'
        if (prop(instance, DEVPKEY_Device_Address) != port or
                prop(instance, DEVPKEY_Device_Parent) != parent):
            raise ValueError
    finally:
        # Cleanup must not overwrite the stage of an exception from the walk.
        walk_failed = sys.exc_info()[0] is not None
        if not walk_failed:
            failure_stage = 'close_parent_hub'
        if not kernel32.CloseHandle(handle) and not walk_failed:
            raise ValueError
    # Stable, aggregate-only schema. Never include the target, port, path,
    # descriptor index, interface number, endpoint address, or raw bytes.
    result = {
        'status': 'complete',
        'configuration_count': counts['configurations'],
        'configuration_interface_declaration_count': counts['configuration_interface_declarations'],
        'interface_count': counts['interfaces'],
        'interface_descriptor_count': counts['interface_descriptors'],
        'alternate_setting_count': counts['alternate_settings'],
        'endpoint_descriptor_count': counts['endpoint_descriptors'],
        'endpoint_descriptor_count_expected': counts['endpoint_descriptors_expected'],
        'interface_class_subclass_protocol_counts': dict(sorted(counts['interface_classes'].items())),
        'cdc_ncm_functional_descriptor_count': counts['cdc_ncm_functional_descriptors'],
        'cdc_union_descriptor_count': counts['cdc_union_descriptors'],
        'cdc_union_slave_relation_count': counts['cdc_union_slave_relations'],
        'cdc_union_slave_count_distribution': dict(sorted(counts['cdc_union_slave_count_distribution'].items())),
        'class_specific_interface_descriptor_count': counts['cs_interface_descriptors'],
        'class_specific_interface_subtype_counts': dict(sorted(counts['cs_interface_subtypes'].items())),
        'recognized_class_specific_interface_descriptor_count': counts['known_cs_interface_descriptors'],
        'unknown_class_specific_interface_descriptor_count': counts['unknown_cs_interface_descriptors'],
        'iad_descriptor_count': counts['iad_descriptors'],
        'iad_interfaces_covered_count': counts['iad_interfaces_covered'],
        'iad_interface_range_length_distribution': dict(sorted(counts['iad_interface_range_lengths'].items())),
    }
    if include_normalized:
        result['normalized_descriptor_tree'] = {
            'source': DESCRIPTOR_SOURCE,
            'device': {
                'usb_version_bcd': _observed(struct.unpack_from('<H', device, 2)[0]),
                'class_code': _observed(device[4]),
                'subclass_code': _observed(device[5]),
                'protocol_code': _observed(device[6]),
                'endpoint_zero_max_packet_size': _observed(device[7]),
                'configuration_count': _observed(device[17]),
            },
            'configurations': normalized_configurations,
        }
    return result


def main():
    global failure_stage
    args = sys.argv[1:]
    if args not in ([], ['--normalized']):
        raise SystemExit('Usage: win_usb_descriptor_summary.py [--normalized] < instance-id-on-stdin')
    include_normalized = args == ['--normalized']
    instance = sys.stdin.readline().rstrip('\r\n')
    if not instance:
        raise SystemExit('Provide one target instance ID line on stdin.')
    try:
        result = run(instance, include_normalized=include_normalized)
    except Exception:
        # Avoid exception text: Windows errors can embed paths or device data.
        print(json.dumps({'status': 'failed', 'stage': failure_stage,
                          'failure_type': 'windows_or_descriptor_error',
                          'descriptor_data_emitted': False},
                         sort_keys=True, separators=(',', ':')))
        raise SystemExit(1)
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    main()
