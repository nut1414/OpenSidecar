"""Differential verification against one reviewed, pinned pyatv source file."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
from uuid import UUID
from opack_inspect import decode

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('reference', type=Path)
args = parser.parse_args()
expected = 'a91fdfaddeb4587835c1a160b5bdc5122b0bedaa54d7e045343052ff6c07e803'
if hashlib.sha256(args.reference.read_bytes()).hexdigest() != expected:
    parser.exit(2, 'Reference source hash mismatch\n')
spec = importlib.util.spec_from_file_location('reference_opack', args.reference)
reference = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reference)
values = [None, True, False, 0, 39, 40, 255, 256, 65535, 65536, 2**32, 1.25,
    '', 'abc', 'è' * 50, b'abc', bytes(512), UUID(int=1), ['abc', 'abc'],
    list(range(16)), {str(i): i for i in range(16)},
    ['str' + str(i) for i in range(40)] + ['str39']]
for value in values:
    if decode(reference.pack(value)) != value:
        parser.exit(1, 'Reference decoding mismatch\n')
print(json.dumps({'reference_sha256': expected, 'reference_vectors': len(values),
                  'all_passed': True, 'sidecar_wire_compatibility': 'unverified'}))
