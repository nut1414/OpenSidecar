"""Generate a display-init profile JSON for OpenSidecarNativeProbe.

On macOS, --local generates a fresh iPad Companion offer using AVConference.
The older log path builds a profile from a com.apple.sidecar Dinit event
(run-logs/sidecar-relay-bytes-*.log). The AVC offer is rebuilt with the clone's
own bplist layout (so it passes ValidateSidecarAvcOfferBinaryPlist) reusing the
captured H.264 media blob and endpoint identity, with a FRESH CallID. The
`defaults` field uses an empty OPACK dictionary for receiver defaults.

Profile JSON keys (see LoadSidecarDisplayInitProfile):
  version:1, avcOfferBase64, defaultsOpackBase64, sidecarVersion.

The output contains session identifiers. Keep it private. The default output
directory is run-logs/ (git-ignored).

Usage: python make_display_init_profile.py [bytes-log] [out.json] [sidecarVersion]
       python3 make_display_init_profile.py --local [out.json]
"""
import argparse
import base64
import glob
import json
import os
import plistlib
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid
import zlib

HERE = os.path.dirname(__file__)
sys.path.insert(0, HERE)
import opack_decode as op
import avc_offer_crosscheck as cc


def fresh_call_id():
    return str(uuid.uuid4()).upper()  # 36 chars, hex + hyphens


def local_profile(raw_offer, system_version):
    """Accept only the four media fields that the Windows profile loader uses."""
    if not re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,3}', system_version) or len(system_version) > 32:
        raise ValueError('Unexpected macOS version')
    if len(raw_offer) > 1024 * 1024:
        raise ValueError('Oversized media offer')
    fields = plistlib.loads(raw_offer, fmt=plistlib.FMT_BINARY)
    if not isinstance(fields, dict) or set(fields) != {
        'avcMediaStreamNegotiatorMode', 'avcMediaStreamNegotiatorMediaBlob',
        'avcMediaStreamOptionCallID', 'avcMediaStreamOptionRemoteEndpointInfo',
    }:
        raise ValueError('Unexpected media offer fields')
    mode = fields['avcMediaStreamNegotiatorMode']
    blob = fields['avcMediaStreamNegotiatorMediaBlob']
    endpoint = fields['avcMediaStreamOptionRemoteEndpointInfo']
    call = fields['avcMediaStreamOptionCallID']
    if (type(mode) is not int or mode != 1 or not isinstance(blob, bytes) or
            not isinstance(endpoint, bytes) or not endpoint or not isinstance(call, str) or
            str(uuid.UUID(call)).upper() != call.upper()):
        raise ValueError('Invalid mode 1 offer')
    stream = zlib.decompressobj()
    try:
        media = stream.decompress(blob, 1024 * 1024)
    except zlib.error as exc:
        raise ValueError('Invalid compressed media settings') from exc
    if not stream.eof or stream.unused_data or not media:
        raise ValueError('Invalid compressed media settings')
    # Keep the fresh call ID and both media fields from this same negotiation.
    offer = cc.clone_build_avc_bplist(blob, call, endpoint)
    if len(offer) > 1024 * 1024 or plistlib.loads(offer) != fields:
        raise ValueError('Media offer did not survive serialization')
    return {
        'version': 1,
        'avcOfferBase64': base64.b64encode(offer).decode('ascii'),
        'defaultsOpackBase64': base64.b64encode(b'\xe0').decode('ascii'),
        'sidecarVersion': system_version,
    }


def generate_local(output):
    if sys.platform != 'darwin':
        raise SystemExit('The local media offer requires macOS.')
    source = Path(__file__).with_name('local_display_offer.m')
    try:
        with tempfile.TemporaryDirectory(prefix='opensidecar-media-') as tmp:
            executable = Path(tmp) / 'offer'
            subprocess.run(['/usr/bin/xcrun', 'clang', '-fobjc-arc', '-framework',
                            'Foundation', source, '-o', executable], check=True, timeout=60)
            raw = subprocess.run([executable], capture_output=True, check=True, timeout=15).stdout
        version = subprocess.check_output(['/usr/bin/sw_vers', '-productVersion'], timeout=5).decode().strip()
        profile = local_profile(raw, version)
    except (OSError, subprocess.SubprocessError, ValueError, plistlib.InvalidFileException):
        raise SystemExit('Cannot generate an iPad Companion video offer. Check macOS and the Xcode command line tools.') from None
    write_local_profile(output, profile)
    print('Created a local display profile. Pairing and iPad playback were not tested.')


def write_local_profile(output, profile):
    """Never truncate, follow a symlink or replace a previously validated profile."""
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        fd = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise SystemExit('A file already exists at this location. Choose a new output path.') from None
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        json.dump(profile, handle, indent=2)
        handle.write('\n')


def extract_defaults_opack(dinit_body):
    marker = bytes([0x48]) + b'defaults'
    at = dinit_body.find(marker)
    if at < 0:
        raise SystemExit('no defaults dict in captured body')
    start = at + len(marker)           # points at the 0xE0-range dict tag
    _, end = op.decode(dinit_body, start)
    return dinit_body[start:end]


def main():
    args = sys.argv[1:]
    if args and args[0].startswith('-'):
        parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
        parser.add_argument('--local', action='store_true', required=True,
                            help='Create a new video offer using the local macOS media framework.')
        parser.add_argument('output', type=Path, nargs='?', default=Path('run-logs/display-init-profile.json'))
        generate_local(parser.parse_args(args).output)
        return
    logs = [args[0]] if args and args[0].endswith('.log') else sorted(
        glob.glob(os.path.join('run-logs', 'sidecar-relay-bytes-*.log')))
    if not logs:
        raise SystemExit('no bytes-capture log found')
    out_path = next((a for a in args if a.endswith('.json')), os.path.join('run-logs', 'display-init-profile.json'))
    sidecar_version = next((a for a in args if not a.endswith(('.log', '.json'))), '14.8.9')

    body = cc.load_dinit_body(logs[-1])
    bp = cc.extract_avc_bplist(body)
    if not bp:
        raise SystemExit('no avc bplist in capture')
    avc = plistlib.loads(bp)
    compressed_blob = avc['avcMediaStreamNegotiatorMediaBlob']
    endpoint_info = avc['avcMediaStreamOptionRemoteEndpointInfo']

    call_id = fresh_call_id()
    offer = cc.clone_build_avc_bplist(compressed_blob, call_id, endpoint_info)
    # Sanity: our re-encode must still parse to the four expected keys.
    reparsed = plistlib.loads(offer)
    assert set(reparsed) == set(avc) and reparsed['avcMediaStreamNegotiatorMode'] == 1

    # The live 14.8.9 Dinit `defaults` is a UI-settings dict (doubleTapEnabled,
    # sidebar*, touchBar*, recents). The clone's HasObservedSidecarInitDefaultsSchema
    # only accepts {cipher,codec,llw,tiles} (or empty), so those UI keys are
    # rejected. An empty dict is accepted and, per the receiver, leaves every
    # setting at its default — the correct loadable choice for a first run.
    captured_defaults = op.decode(extract_defaults_opack(body))[0]
    defaults_opack = bytes([0xE0])  # OPACK empty dictionary
    assert op.decode(defaults_opack)[0] == {}, 'empty defaults did not encode'

    profile = {
        'version': 1,
        'avcOfferBase64': base64.b64encode(offer).decode('ascii'),
        'defaultsOpackBase64': base64.b64encode(defaults_opack).decode('ascii'),
        'sidecarVersion': sidecar_version,
    }
    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump(profile, f, indent=2)
    print('wrote', out_path)
    print('  avcOffer bytes   :', len(offer), '(fresh CallID)')
    print('  defaults OPACK   : empty dict (clone schema accepts cipher/codec/llw/tiles only)')
    print('  captured UI defaults (not sent; clone does not model them):', list(captured_defaults))
    print('  sidecarVersion   :', sidecar_version)


if __name__ == '__main__':
    main()
