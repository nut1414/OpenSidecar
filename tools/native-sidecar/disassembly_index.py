"""Index bounded text evidence from existing ipsw disassembly, entirely offline.

This finds textual references and direct branches, not a complete call graph.
Swift witness tables, indirect calls and PAC pointers need separate analysis.
Keep the resulting derived binary excerpts outside Git.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re


def index(path, needles, context=6, max_matches=64):
    if path.stat().st_size > 64 * 1024 * 1024:
        raise ValueError('Disassembly input exceeds 64 MiB')
    raw = path.read_bytes()
    lines = raw.decode('utf-8').splitlines()
    function, matches, total = None, [], 0
    for i, line in enumerate(lines):
        if re.fullmatch(r'sub_[0-9a-fA-F]+:', line):
            function = line[:-1]
        if not line.startswith('0x') or not any(needle in line for needle in needles):
            continue
        total += 1
        if len(matches) < max_matches:
            address = line.split(':', 1)[0]
            branch = re.search(r'\b(bl|b)\s+(0x[0-9a-fA-F]+)\b', line)
            matches.append({'address': address, 'function': function,
                'direct_branch_target': branch.group(2) if branch else None,
                'context': lines[max(0, i - context):i + context + 1]})
    return {'input_sha256': hashlib.sha256(raw).hexdigest(),
        'needles': needles, 'matching_instructions': total,
        'output_truncated': total > len(matches), 'matches': matches,
        'scope': 'text references; indirect/data references are not resolved'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('--contains', action='append', required=True)
    parser.add_argument('--binary', type=Path, help='Original binary, for a provenance hash')
    parser.add_argument('--output', type=Path, required=True, help='Ignored evidence file; refuses overwrite')
    args = parser.parse_args()
    result = index(args.input, args.contains)
    if args.binary:
        result['binary_sha256'] = hashlib.sha256(args.binary.read_bytes()).hexdigest()
    with args.output.open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2)
    print(json.dumps({'matches': result['matching_instructions'],
                      'output_truncated': result['output_truncated']}))
