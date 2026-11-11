#!/usr/bin/env python3
"""Group per-APK SDK inventories and expose SDK/host UUID overlaps for review."""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path


def summarize(paths: list[Path]) -> dict:
    reports = []
    for path in paths:
        data = json.loads(path.read_text(encoding='utf-8'))
        if data.get('schema_version') != 1 or not isinstance(data.get('detected_sdks'), list):
            raise ValueError(f'not an SDK inventory: {path}')
        reports.append((path, data))
    catalog_hashes = {r.get('catalog_sha256') for _, r in reports}
    if None in catalog_hashes or len(catalog_hashes) > 1:
        raise ValueError('inventories must identify the same catalog SHA-256')
    groups = {}
    contexts = defaultdict(list)
    libraries = defaultdict(list)
    coverage = []
    seen_apks = set()
    for path, report in reports:
        sha = report.get('apk_sha256')
        if sha and sha in seen_apks:
            raise ValueError(f'duplicate APK SHA-256 in reports: {sha}')
        if sha:
            seen_apks.add(sha)
        identity = {'apk_sha256': sha, 'apk': report.get('inputs', {}).get('apk'),
                    'inventory': str(path), 'source_coverage': report.get('source_coverage', 'unreported')}
        coverage.append(identity)
        for sdk in report['detected_sdks']:
            group = groups.setdefault(sdk['id'], {'id': sdk['id'], 'name': sdk['name'],
                'sdk_owner': sdk.get('sdk_owner'), 'review_status': sdk.get('review_status'),
                'legacy_attribution': sdk.get('legacy_attribution'), 'references': sdk.get('references', []),
                'apks': [], 'uuid_candidates': {}})
            group['apks'].append({**identity, 'indicators': sdk.get('indicators', [])})
            for indicator in sdk.get('indicators', []):
                digest = indicator.get('sha256')
                if indicator.get('kind') in ('apk_member', 'nonjava_assembly') and isinstance(digest, str):
                    libraries[digest].append({**identity, 'sdk_id': sdk['id'], 'path': indicator.get('path')})
        for uuid, observations in report.get('uuid_contexts', {}).items():
            for observation in observations:
                row = {**identity, **observation}
                contexts[uuid].append(row)
                for sdk_id in observation.get('sdk_ids', []):
                    if sdk_id not in groups:
                        raise ValueError(f'{path}: UUID references an undetected SDK {sdk_id}')
                    groups[sdk_id]['uuid_candidates'].setdefault(uuid, []).append(row)
    sdk_uuids = {u for group in groups.values() for u in group['uuid_candidates']}
    overlaps = {}
    for uuid in sorted(sdk_uuids):
        observations = contexts[uuid]
        sdk_ids = {sid for row in observations for sid in row.get('sdk_ids', [])}
        if len(sdk_ids) > 1 or any(not row.get('sdk_ids') for row in observations):
            overlaps[uuid] = observations
    return {'schema_version': 1, 'catalog_sha256': next(iter(catalog_hashes), None),
            'notice': 'Review leads only. SDK and host contexts may reuse a UUID differently; verify each exact use and owner.',
            'input_report_count': len(reports), 'apk_coverage': coverage,
            'sdk_groups': [groups[k] for k in sorted(groups)],
            'repeated_library_sha256': {h: rows for h, rows in sorted(libraries.items())
                                        if len({r.get('apk_sha256') or r['inventory'] for r in rows}) > 1},
            'sdk_host_or_cross_sdk_overlaps': overlaps}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs', nargs='+', type=Path, help='SDK report files or directories')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(argv)
    paths = sorted({p for arg in args.inputs for p in
                    (arg.rglob('*.sdk-inventory.json') if arg.is_dir() else [arg])})
    try:
        if not paths:
            raise ValueError('no SDK inventory reports found')
        result = summarize(paths)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    except (OSError, ValueError, TypeError) as exc:
        print(f'SDK summary failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
