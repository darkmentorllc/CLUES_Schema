#!/usr/bin/env python3
"""Build the extractor's role-aware UUID16 snapshot from SIG YAML files."""
import argparse
import json
import re
from pathlib import Path

ROLE_FILES = {
    'gatt_services': 'service_uuids.yaml',
    'gatt_characteristics': 'characteristic_uuids.yaml',
    'sdp_services': 'service_class.yaml',
}
UUID_PATTERN = re.compile(r'uuid:\s*0x([0-9a-f]{4})(?:\s|$)', re.I)


def values(path):
    return {v.lower() for v in UUID_PATTERN.findall(path.read_text(encoding='utf-8'))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('assigned_dir', type=Path, help='SIG assigned_numbers/uuids directory')
    parser.add_argument('output', type=Path, help='output JSON path')
    args = parser.parse_args()
    files = sorted(p for p in args.assigned_dir.glob('*.yaml') if p.name != 'member_uuids.yaml')
    if not files or any(not (args.assigned_dir / f).is_file() for f in ROLE_FILES.values()):
        parser.error('assigned_dir must contain the SIG UUID YAML files and all role files')
    out = {
        'description': 'Snapshot of Bluetooth SIG assigned 16-bit UUIDs outside member_uuids.yaml; a lead for filtering standard assignments, not proof that a value cannot be reused in another role.',
        'source': 'https://bitbucket.org/bluetooth-SIG/public/src/main/assigned_numbers/uuids/',
        'source_files': [p.name for p in files],
        'uuid16': sorted(set().union(*(values(p) for p in files))),
        'role_uuid16': {role: sorted(values(args.assigned_dir / f)) for role, f in ROLE_FILES.items()},
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    tmp = args.output.with_suffix(args.output.suffix + '.tmp')
    tmp.write_text(json.dumps(out, indent=2) + '\n', encoding='utf-8')
    tmp.replace(args.output)
    print(f'{len(out["uuid16"])} SIG UUID16 values written to {args.output}')


if __name__ == '__main__':
    main()
