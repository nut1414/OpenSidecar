"""Generate a display-init profile JSON for OpenSidecarNativeProbe (argv[7]).

Device-free: builds the profile from a captured com.apple.sidecar Dinit event
(run-logs/sidecar-relay-bytes-*.log). The AVC offer is rebuilt with the clone's
own bplist layout (so it passes ValidateSidecarAvcOfferBinaryPlist) reusing the
captured H.264 media blob and endpoint identity, with a FRESH CallID. The
`defaults` dict is taken verbatim from the capture (guaranteed-valid OPACK).

Profile JSON keys (see LoadSidecarDisplayInitProfile):
  version:1, avcOfferBase64, defaultsOpackBase64, sidecarVersion.

The output contains per-session identifiers, so it is written under run-logs/
(git-ignored), never committed.

Usage: python make_display_init_profile.py [bytes-log] [out.json] [sidecarVersion]
"""
import base64
import glob
import json
import os
import plistlib
import sys
import uuid

HERE = os.path.dirname(__file__)
sys.path.insert(0, HERE)
import opack_decode as op
import avc_offer_crosscheck as cc


def fresh_call_id():
    return str(uuid.uuid4()).upper()  # 36 chars, hex + hyphens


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
    print('  avcOffer bytes   :', len(offer), '(fresh CallID %s)' % call_id)
    print('  defaults OPACK   : empty dict (clone schema accepts cipher/codec/llw/tiles only)')
    print('  captured UI defaults (not sent; clone does not model them):', list(captured_defaults))
    print('  sidecarVersion   :', sidecar_version)


if __name__ == '__main__':
    main()
