"""Single RPPairing handshake observation, with no enrollment/verify fallback."""
import json
import struct
from usbmux_probe import recv_exact

MAGIC = b'RPPairing'
LIMIT = 16384


def frame():
    envelope = {'message': {'plain': {'_0': {'request': {'_0': {'handshake': {'_0': {
        'hostOptions': {'attemptPairVerify': True}, 'wireProtocolVersion': 19}}}}}}},
        'originatedBy': 'host', 'sequenceNumber': 0}
    data = json.dumps(envelope, separators=(',', ':')).encode('utf-8')
    return MAGIC + struct.pack('>H', len(data)) + data


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON field')
        result[key] = value
    return result


def metadata(data):
    envelope = json.loads(data, object_pairs_hook=unique,
                          parse_constant=lambda value: (_ for _ in ()).throw(ValueError('JSON constant')))
    if not isinstance(envelope, dict) or envelope.get('originatedBy') != 'device':
        raise ValueError('Reply origin')
    sequence = envelope.get('sequenceNumber')
    if type(sequence) is not int or not 0 <= sequence <= 65535:
        raise ValueError('Reply sequence')
    try:
        handshake = envelope['message']['plain']['_0']['response']['_1']['handshake']['_0']
    except (KeyError, TypeError):
        raise ValueError('Missing handshake') from None
    if not isinstance(handshake, dict) or len(handshake) > 64:
        raise ValueError('Handshake shape')
    report = {'handshake_observed': True, 'response_sequence': sequence,
              'enrollment_attempted': False, 'peer_identity_trusted': False,
              'native_session_verified': False}
    for name in ('wireProtocolVersion', 'minWireProtocolVersion', 'maxWireProtocolVersion'):
        value = handshake.get(name)
        if type(value) is int and 0 <= value <= 65535:
            report[name] = value
    for name in ('allowsIncomingTunnelConnections', 'supportsRemotePairing'):
        if type(handshake.get(name)) is bool:
            report[name] = handshake[name]
    info = handshake.get('peerDeviceInfo')
    report['peer_device_info_present'] = isinstance(info, dict)
    if isinstance(info, dict):
        report['peer_info_field_count'] = len(info)
        identifier = info.get('identifier')
        if isinstance(identifier, str) and len(identifier) <= 256:
            report['peer_identifier_length'] = len(identifier)
    return report


def observe(channel):
    channel.sendall(frame())
    header = recv_exact(channel, len(MAGIC) + 2)
    if header[:len(MAGIC)] != MAGIC:
        raise ValueError('Reply magic')
    size = struct.unpack('>H', header[-2:])[0]
    if not 1 <= size <= LIMIT:
        raise ValueError('Reply budget')
    return metadata(recv_exact(channel, size))
