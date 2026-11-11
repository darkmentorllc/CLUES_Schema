#!/usr/bin/env python3
"""Inventory known Bluetooth SDK evidence without attributing or filtering UUIDs.

Scans a predecompiled source tree/archive and, optionally, APK or non-Java
sidecar member names. Results are review leads tied to individual files. A
match never changes CLUES records and is not proof of a UUID's owner or role.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tarfile
import tempfile
import zipfile
from collections import defaultdict
from pathlib import Path, PurePosixPath

import predecompiled_cache
import predecompiled_nonjava

DEFAULT_CATALOG = Path(__file__).resolve().parent.parent / 'config' / 'bt_sdk_catalog.json'
UUID_RE = re.compile(r'(?i)(?<![0-9a-f])[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?![0-9a-f])')
PACKAGE_RE = re.compile(r'(?m)^\s*package\s+([\w.]+)\s*;')
SHORT_RE = re.compile(r'(?i)\b([a-z_][a-z0-9_]*)\s*=\s*["\'](?:0x)?([0-9a-f]{4})["\']')
BASE_UUID_RE = re.compile(r'^0000([0-9a-f]{4})-0000-1000-8000-00805f9b34fb$')
MAX_SOURCE_BYTES = 4 * 1024 * 1024
_CACHE_UNSPECIFIED = object()


def load_catalog(path: Path) -> dict:
    data = json.loads(path.read_text(encoding='utf-8'))
    if data.get('schema_version') != 1 or not isinstance(data.get('sdks'), list):
        raise ValueError('unsupported SDK catalog schema')
    seen = set()
    for sdk in data['sdks']:
        ident = sdk.get('id')
        if not isinstance(ident, str) or not ident or ident in seen:
            raise ValueError('each SDK needs a unique nonempty id')
        seen.add(ident)
        if not sdk.get('indicators'):
            raise ValueError(f'{ident}: at least one indicator is required')
        for indicator in sdk['indicators']:
            kind = indicator.get('kind')
            if kind == 'java_package_prefix':
                val = indicator.get('value', '')
                if (not re.fullmatch(r'[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+', val)
                        or val in {'com.android', 'com.google', 'org.apache', 'androidx.core'}
                        or (val.count('.') == 1 and len(val.split('.')[-1]) < 4)):
                    raise ValueError(f'{ident}: package prefix is too generic or invalid')
            elif kind == 'java_class_marker':
                if (not re.fullmatch(r'[A-Za-z_$][\w$]*\.java', indicator.get('filename', ''))
                        or not indicator.get('contains_all')):
                    raise ValueError(f'{ident}: class markers require a file name and content markers')
                if not all(isinstance(v, str) and len(v) >= 6 for v in indicator['contains_all']):
                    raise ValueError(f'{ident}: content markers must be distinctive strings')
            elif kind == 'java_content_markers':
                markers = indicator.get('contains_all')
                if (not isinstance(markers, list) or len(markers) < 2
                        or not all(isinstance(v, str) and len(v) >= 16 for v in markers)):
                    raise ValueError(f'{ident}: content-only signatures require at least two long markers')
            elif kind == 'library_basename':
                val = indicator.get('value', '')
                if PurePosixPath(val).name != val or not re.search(r'\.(?:dll|aar|jar|so)$', val, re.I):
                    raise ValueError(f'{ident}: library indicator must be an exact basename')
            elif kind in ('library_sha256', 'java_source_sha256'):
                if not re.fullmatch(r'[0-9a-f]{64}', indicator.get('value', '')):
                    raise ValueError(f'{ident}: SHA-256 indicator must be 64 lowercase hex digits')
            else:
                raise ValueError(f'{ident}: unsupported indicator {kind!r}')
    return data


def source_items(path: Path):
    """Yield source file names and bytes, with no extraction of tar members."""
    if path.is_dir():
        source_root = path / 'sources' if (path / 'sources').is_dir() else path
        for file in sorted(source_root.rglob('*.java')):
            if not file.is_file() or file.is_symlink():
                continue
            name = 'sources/' + file.relative_to(source_root).as_posix()
            yield name, file.read_bytes() if file.stat().st_size <= MAX_SOURCE_BYTES else None
    else:
        with tarfile.open(path, mode='r|*') as archive:
            for member in archive:
                name = member.name.removeprefix('./')
                if (member.isfile() and name.startswith('sources/') and name.endswith('.java')
                        and '..' not in PurePosixPath(name).parts):
                    if member.size > MAX_SOURCE_BYTES:
                        yield name, None
                        continue
                    file = archive.extractfile(member)
                    if file is not None:
                        yield name, file.read()


def library_items(apk: Path | None, nonjava: Path | None, expected_names: set[str], expected_hashes: set[str]):
    if apk:
        with zipfile.ZipFile(apk) as archive:
            for member in archive.infolist():
                basename = PurePosixPath(member.filename).name.casefold()
                is_library = bool(re.search(r'\.(?:dll|aar|jar|so)$', basename))
                if not member.is_dir() and (basename in expected_names or (expected_hashes and is_library)):
                    digest = hashlib.sha256()
                    with archive.open(member) as stream:
                        for block in iter(lambda: stream.read(1024 * 1024), b''):
                            digest.update(block)
                    yield member.filename, 'apk_member', digest.hexdigest()
    if nonjava:
        with tarfile.open(nonjava, mode='r|*') as archive:
            expected = None
            found = set()
            for member in archive:
                if member.isfile() and member.name.removeprefix('./') == 'nonjava.json':
                    file = archive.extractfile(member)
                    if file is None or member.size > MAX_SOURCE_BYTES:
                        raise ValueError('invalid non-Java sidecar metadata')
                    meta = json.load(file)
                    expected = {a['member']: a for a in meta.get('assemblies', [])
                                if isinstance(a.get('name'), str) and isinstance(a.get('member'), str)
                                and (PurePosixPath(a['name']).name.casefold() in expected_names
                                     or str(a.get('sha256', '')).lower() in expected_hashes)}
                elif expected is not None and member.isfile() and member.name in expected:
                    file = archive.extractfile(member)
                    if file is None:
                        raise ValueError('unreadable non-Java assembly')
                    digest = hashlib.sha256()
                    for block in iter(lambda: file.read(1024 * 1024), b''):
                        digest.update(block)
                    actual = digest.hexdigest()
                    assembly = expected[member.name]
                    if assembly.get('sha256') and assembly['sha256'].lower() != actual:
                        raise ValueError('non-Java assembly hash does not match its sidecar metadata')
                    found.add(member.name)
                    yield assembly['name'], 'nonjava_assembly', actual
            if expected is None:
                raise ValueError('non-Java sidecar lacks nonjava.json')
            if set(expected) != found:
                raise ValueError('non-Java sidecar is missing a catalog-matched assembly')


def inventory(catalog: dict, sources: Path | None, apk: Path | None = None,
              nonjava: Path | None = None) -> dict:
    sdks = catalog['sdks']
    matches = defaultdict(list)
    contexts = defaultdict(list)
    sdk_uuids = set()
    skipped = []
    source_count = 0
    source_hashes_enabled = any(i['kind'] == 'java_source_sha256' for sdk in sdks for i in sdk['indicators'])
    if sources:
        for name, content in source_items(sources):
            source_count += 1
            if content is None or len(content) > MAX_SOURCE_BYTES:
                skipped.append(name)
                continue
            code = content.decode('utf-8', errors='replace')
            package = PACKAGE_RE.search(code)
            package = package.group(1) if package else None
            source_hash = hashlib.sha256(content).hexdigest() if source_hashes_enabled else None
            file_sdks = set()
            for sdk in sdks:
                for indicator in sdk['indicators']:
                    kind = indicator['kind']
                    if kind == 'java_package_prefix':
                        prefix = indicator['value']
                        hit = package is not None and (package == prefix or package.startswith(prefix + '.'))
                    elif kind == 'java_class_marker':
                        hit = (PurePosixPath(name).name == indicator['filename'] and
                               all(marker in code for marker in indicator['contains_all']))
                    elif kind == 'java_content_markers':
                        folded_code = code.casefold()
                        hit = all(marker.casefold() in folded_code for marker in indicator['contains_all'])
                    elif kind == 'java_source_sha256':
                        hit = source_hash == indicator['value']
                    else:
                        continue
                    if hit:
                        file_sdks.add(sdk['id'])
                        match = {'kind': kind, 'path': name, 'package': package}
                        if kind == 'java_source_sha256':
                            match['sha256'] = source_hash
                        matches[sdk['id']].append(match)
            for line_no, line in enumerate(code.splitlines(), 1):
                if line.lstrip().startswith(('@Metadata(', '//', '*', '/*')):
                    continue
                values = {v.lower() for v in UUID_RE.findall(line)}
                values.update(value.lower() for field, value in SHORT_RE.findall(line)
                              if any(part in field.upper() for part in ('UUID', 'SERVICE', 'CHARACTERISTIC')))
                for value in values:
                    base = BASE_UUID_RE.fullmatch(value)
                    uuid = base.group(1) if base else value
                    contexts[uuid].append({'path': name, 'line': line_no, 'sdk_ids': sorted(file_sdks)})
                    if file_sdks:
                        sdk_uuids.add(uuid)
    library_names = {i['value'].casefold() for sdk in sdks for i in sdk['indicators'] if i['kind'] == 'library_basename'}
    library_hashes = {i['value'] for sdk in sdks for i in sdk['indicators'] if i['kind'] == 'library_sha256'}
    for name, kind, digest in library_items(apk, nonjava, library_names, library_hashes):
        basename = PurePosixPath(name).name
        for sdk in sdks:
            matched_by = [i['kind'] for i in sdk['indicators'] if
                          (i['kind'] == 'library_basename' and i['value'].casefold() == basename.casefold())
                          or (i['kind'] == 'library_sha256' and i['value'] == digest)]
            if matched_by:
                matches[sdk['id']].append({'kind': kind, 'path': name, 'sha256': digest, 'matched_by': matched_by})
    found = []
    for sdk in sdks:
        if sdk['id'] in matches:
            found.append({'id': sdk['id'], 'name': sdk['name'], 'sdk_owner': sdk.get('sdk_owner'),
                          'review_status': sdk.get('review_status', 'unverified'), 'legacy_attribution': sdk.get('legacy_attribution'),
                          'references': sdk.get('references', []), 'indicators': matches[sdk['id']]})
    return {'schema_version': 1,
            'notice': 'Review leads only: SDK presence does not prove UUID ownership, role, parent, or absence from other code. UUID candidates are grouped by source file; a matching file can mix SDK and product-specific identifiers.',
            'inputs': {'sources': str(sources) if sources else None, 'apk': str(apk) if apk else None,
                       'nonjava_sidecar': str(nonjava) if nonjava else None},
            'source_files_scanned': source_count, 'oversize_sources_skipped': skipped,
            'uuid_scope': 'Full UUID literals and explicit four-digit UUID/service/characteristic string constants only; not an exhaustive UUID extractor.',
            'detected_sdks': found,
            'sdk_scoped_uuid_candidates': sorted(sdk_uuids),
            'uuid_contexts': {u: contexts[u] for u in sorted(contexts)}}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def report_path(output_dir: Path, apk_sha256: str) -> Path:
    if not re.fullmatch(r'[0-9a-f]{64}', apk_sha256):
        raise ValueError('missing or invalid APK SHA-256')
    return output_dir / (apk_sha256 + '.sdk-inventory.json')


def report_is_current(path: Path, apk_sha256: str, catalog_path: Path,
                      source_cache: str | Path | None | object = _CACHE_UNSPECIFIED) -> bool:
    try:
        report = json.loads(path.read_text(encoding='utf-8'))
        if not (report.get('schema_version') == 1 and report.get('apk_sha256') == apk_sha256
                and report.get('catalog_sha256') == sha256_file(catalog_path)):
            return False
        if source_cache is not _CACHE_UNSPECIFIED and source_cache:
            old_source = report.get('inputs', {}).get('sources')
            # A fresh, subsequently discarded JADX tree is itself valid evidence;
            # do not replace it just because a cache later appears.
            if old_source != 'temporary JADX tree':
                return (old_source == str(source_cache) and report.get('source_cache_metadata') ==
                        predecompiled_cache.read_meta(str(source_cache)))
        return True
    except (OSError, ValueError, TypeError):
        return False


def write_extraction_inventory(apk: Path, scan_target: Path, sources: Path | None,
                               output_dir: Path, catalog_path: Path, fingerprint: str,
                               source_cache: str | None = None) -> Path:
    """Inventory an extraction's existing tree without rerunning JADX."""
    catalog = load_catalog(catalog_path)
    sidecar = predecompiled_nonjava.find_sidecar(str(apk))
    report = inventory(catalog, sources, scan_target, sidecar)
    report['apk_sha256'] = sha256_file(apk)
    report['apk_fingerprint'] = fingerprint
    report['catalog_sha256'] = sha256_file(catalog_path)
    report['inputs']['apk'] = str(apk)
    report['inputs']['sources'] = source_cache or ('temporary JADX tree' if sources else None)
    report['apk_member_coverage'] = ('outer_xapk_only' if scan_target.suffix.lower() == '.xapk'
                                     else 'apk_members')
    meta = predecompiled_cache.read_meta(str(sources)) if sources else None
    report['source_cache_metadata'] = meta
    report['source_coverage'] = ('no_jadx_source' if sources is None else
                                 (meta or {}).get('status', 'fresh_jadx_tree'))
    report['nonjava_bound_to_apk'] = bool(sidecar)
    output_dir.mkdir(parents=True, exist_ok=True)
    destination = report_path(output_dir, report['apk_sha256'])
    fd, temporary = tempfile.mkstemp(prefix='.sdk-inventory-', dir=output_dir, text=True)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(report, stream, indent=2, ensure_ascii=False)
            stream.write('\n')
        os.replace(temporary, destination)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return destination


def write_checkpoint_inventory(apk: Path, output_dir: Path, catalog_path: Path,
                               fingerprint: str, predecompiled_roots: tuple[str, ...] | None) -> Path:
    """Inventory an already-processed APK using a valid cache, never rerunning JADX."""
    entry = (predecompiled_cache.find_predecompiled(str(apk), extra_roots=predecompiled_roots)
             if predecompiled_roots is not None else None)
    return write_extraction_inventory(apk, apk, Path(entry) if entry else None,
                                      output_dir, catalog_path, fingerprint, source_cache=entry)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog', type=Path, default=DEFAULT_CATALOG)
    parser.add_argument('--sources', type=Path, help='JADX tree or cached .jadx.tar.xz')
    parser.add_argument('--apk', type=Path, help='APK to inspect and optionally use for cache lookup')
    parser.add_argument('--predecompiled-dir', action='append', default=[])
    parser.add_argument('--nonjava-archive', type=Path, help='validated .nonjava.tar.xz sidecar')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if not args.sources and not args.apk and not args.nonjava_archive:
            parser.error('provide --sources, --apk, or --nonjava-archive')
        if args.apk and not args.sources:
            entry = predecompiled_cache.find_predecompiled(str(args.apk), extra_roots=args.predecompiled_dir)
            if entry:
                args.sources = Path(entry)
        if args.apk and not args.nonjava_archive:
            args.nonjava_archive = predecompiled_nonjava.find_sidecar(str(args.apk))
        if args.apk and args.nonjava_archive:
            meta = predecompiled_nonjava._first_meta(args.nonjava_archive)
            if not predecompiled_nonjava._matches(meta, str(args.apk)):
                raise ValueError('non-Java sidecar does not match the APK')
        report = inventory(load_catalog(args.catalog), args.sources, args.apk, args.nonjava_archive)
        if args.sources:
            meta = predecompiled_cache.read_meta(str(args.sources)) if args.sources.is_file() or (args.sources / 'predecompile.json').exists() else None
            report['source_cache_metadata'] = meta
            report['cache_bound_to_apk'] = bool(args.apk and meta and
                predecompiled_cache.entry_is_valid(str(args.sources), str(args.apk)))
            if args.apk and meta and not report['cache_bound_to_apk']:
                raise ValueError('source cache does not match the APK or its expected settings')
        report['source_coverage'] = ('no_source_cache' if not args.sources else
                                     (report.get('source_cache_metadata') or {}).get('status', 'unverified_source_tree'))
        report['nonjava_bound_to_apk'] = bool(args.apk and args.nonjava_archive)
        report['catalog_sha256'] = sha256_file(args.catalog)
        if args.apk:
            report['apk_sha256'] = sha256_file(args.apk)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as exc:
        print(f'SDK inventory failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
