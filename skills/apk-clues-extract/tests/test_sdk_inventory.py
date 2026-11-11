import hashlib
import io
import json
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import inventory_bt_sdks as inv
import extract_clues as extract
import summarize_bt_sdk_inventory as summary


@pytest.fixture
def catalog():
    return {'schema_version': 1, 'sdks': [
        {'id': 'sdk', 'name': 'Example SDK', 'sdk_owner': 'Example', 'indicators': [
            {'kind': 'java_package_prefix', 'value': 'com.example.sdk'},
            {'kind': 'java_class_marker', 'filename': 'Distinctive.java', 'contains_all': ['distinct_marker_a', 'distinct_marker_b']},
            {'kind': 'library_basename', 'value': 'example.ble.dll'}]}]}


def test_file_scoping_uuid_collisions_and_short_values(tmp_path, catalog):
    root = tmp_path / 'sources'
    (root / 'sdk').mkdir(parents=True)
    (root / 'host').mkdir()
    uuid = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
    (root / 'sdk' / 'One.java').write_text(
        'package com.example.sdk.device;\nString SERVICE_UUID = "0000ab12-0000-1000-8000-00805f9b34fb";\n'
        'String OTHER_UUID = "' + uuid + '";\nString CHAR_UUID = "beef";\n')
    (root / 'host' / 'Two.java').write_text('package com.example.sdkextra;\nString X = "' + uuid + '";\n')
    result = inv.inventory(catalog, tmp_path)
    assert len(result['detected_sdks']) == 1
    hits = result['uuid_contexts'][uuid]
    assert len(hits) == 2
    assert {tuple(x['sdk_ids']) for x in hits} == {(), ('sdk',)}
    assert 'ab12' in result['uuid_contexts'] and 'beef' in result['uuid_contexts']
    assert result['source_files_scanned'] == 2


def test_class_marker_requires_filename_and_all_markers(tmp_path, catalog):
    root = tmp_path / 'sources'
    root.mkdir()
    (root / 'Distinctive.java').write_text('package a.b;\n// distinct_marker_a\n')
    assert not inv.inventory(catalog, tmp_path)['detected_sdks']
    (root / 'Distinctive.java').write_text('package a.b;\n// distinct_marker_a distinct_marker_b\n')
    result = inv.inventory(catalog, tmp_path)
    assert result['detected_sdks'][0]['indicators'][0]['kind'] == 'java_class_marker'


def test_content_markers_work_across_filenames_and_case(tmp_path):
    root = tmp_path / 'sources'
    root.mkdir()
    first = '5f6d4f53-5f43-4647-5f53-56435f49445f'
    second = '306d4f53-5f43-4647-5f6b-65795f5f5f30'
    catalog = {'schema_version': 1, 'sdks': [{'id': 'protocol', 'name': 'Protocol client',
        'indicators': [{'kind': 'java_content_markers', 'contains_all': [first, second]}]}]}
    path = tmp_path / 'catalog.json'
    path.write_text(json.dumps(catalog))
    (root / 'UnrelatedName.java').write_text(first.upper())
    assert not inv.inventory(inv.load_catalog(path), tmp_path)['detected_sdks']
    (root / 'UnrelatedName.java').write_text(first.upper() + '\n' + second.upper())
    assert inv.inventory(catalog, tmp_path)['detected_sdks'][0]['id'] == 'protocol'
    catalog['sdks'][0]['indicators'][0]['contains_all'] = [first]
    path.write_text(json.dumps(catalog))
    with pytest.raises(ValueError, match='two long markers'):
        inv.load_catalog(path)


def test_source_archive_matches_directory_and_does_not_extract(tmp_path, catalog):
    source = b'package com.example.sdk;\nString UUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";\n'
    archive = tmp_path / 'cache.tar.xz'
    with tarfile.open(archive, 'w:xz') as tar:
        for name in ['sources/com/example/sdk/A.java', 'sources/../../escape.java']:
            info = tarfile.TarInfo(name)
            info.size = len(source)
            tar.addfile(info, io.BytesIO(source))
    result = inv.inventory(catalog, archive)
    assert result['source_files_scanned'] == 1
    assert result['detected_sdks'][0]['indicators'][0]['path'] == 'sources/com/example/sdk/A.java'
    assert not (tmp_path / 'escape.java').exists()


def test_library_basename_and_verified_sidecar_hash(tmp_path, catalog):
    payload = b'verified assembly bytes'
    apk = tmp_path / 'app.apk'
    with zipfile.ZipFile(apk, 'w') as archive:
        archive.writestr('assemblies/EXAMPLE.BLE.DLL', payload)
        archive.writestr('assemblies/not-example.ble.dll', b'other')
    result = inv.inventory(catalog, None, apk)
    hit = result['detected_sdks'][0]['indicators'][0]
    assert hit['kind'] == 'apk_member'
    assert hit['sha256'] == hashlib.sha256(payload).hexdigest()
    sidecar = tmp_path / 'app.nonjava.tar.xz'
    meta = {'assemblies': [{'name': 'example.ble.dll', 'member': 'assemblies/0001.dll',
                            'sha256': hashlib.sha256(payload).hexdigest()}]}
    with tarfile.open(sidecar, 'w:xz') as tar:
        for name, content in [('nonjava.json', json.dumps(meta).encode()), ('assemblies/0001.dll', payload)]:
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    assert inv.inventory(catalog, None, nonjava=sidecar)['detected_sdks'][0]['indicators'][0]['sha256'] == hashlib.sha256(payload).hexdigest()
    meta['assemblies'][0]['sha256'] = '0' * 64
    with tarfile.open(sidecar, 'w:xz') as tar:
        for name, content in [('nonjava.json', json.dumps(meta).encode()), ('assemblies/0001.dll', payload)]:
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    with pytest.raises(ValueError, match='hash'):
        inv.inventory(catalog, None, nonjava=sidecar)


def test_fingerprints_match_renamed_source_and_library(tmp_path):
    source = b'package org.obfuscated;\nString UUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";\n'
    library = b'version-specific library bytes'
    root = tmp_path / 'sources'
    root.mkdir()
    (root / 'A.java').write_bytes(source)
    apk = tmp_path / 'app.apk'
    with zipfile.ZipFile(apk, 'w') as archive:
        archive.writestr('assemblies/renamed.dll', library)
    catalog = {'schema_version': 1, 'sdks': [{'id': 'fingerprinted', 'name': 'SDK', 'indicators': [
        {'kind': 'java_source_sha256', 'value': hashlib.sha256(source).hexdigest()},
        {'kind': 'library_sha256', 'value': hashlib.sha256(library).hexdigest()}]}]}
    catalog_path = tmp_path / 'catalog.json'
    catalog_path.write_text(json.dumps(catalog))
    result = inv.inventory(inv.load_catalog(catalog_path), tmp_path, apk)
    indicators = result['detected_sdks'][0]['indicators']
    assert {i.get('sha256') for i in indicators} == {hashlib.sha256(source).hexdigest(), hashlib.sha256(library).hexdigest()}
    assert result['uuid_contexts']['aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'][0]['sdk_ids'] == ['fingerprinted']
    (root / 'A.java').write_bytes(source + b'changed')
    with zipfile.ZipFile(apk, 'w') as archive:
        archive.writestr('assemblies/renamed.dll', library + b'changed')
    assert not inv.inventory(catalog, tmp_path, apk)['detected_sdks']


def test_real_catalog_valid_and_rejects_generic_or_invalid_indicators(tmp_path):
    assert len(inv.load_catalog(inv.DEFAULT_CATALOG)['sdks']) >= 30
    path = tmp_path / 'catalog.json'
    path.write_text(json.dumps({'schema_version': 1, 'sdks': [{'id': 'bad', 'indicators': [{'kind': 'java_package_prefix', 'value': 'com.google'}]}]}))
    with pytest.raises(ValueError, match='generic'):
        inv.load_catalog(path)


def test_extraction_generates_hash_bound_inventory_without_second_jadx(tmp_path, catalog, monkeypatch):
    apk = tmp_path / 'sample.apk'
    with zipfile.ZipFile(apk, 'w') as archive:
        archive.writestr('classes.dex', b'dummy')
    source_dir = tmp_path / 'jadx'
    source_dir.mkdir()
    (source_dir / 'Sdk.java').write_text(
        'package com.example.sdk;\nString SERVICE_UUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";\n')
    catalog_path = tmp_path / 'catalog.json'
    catalog_path.write_text(json.dumps(catalog))
    calls = []
    monkeypatch.setattr(extract, 'get_apk_metadata', lambda *a: {'has_bt_perm': True, 'package_id': 'com.host.app'})
    monkeypatch.setattr(extract, 'jadx_output_dir', lambda *a, **k: (calls.append(1) or str(source_dir), False))
    monkeypatch.setattr(extract, 'scan_jadx_output', lambda *a: {})
    monkeypatch.setattr(extract, 'filter_vendor_specific', lambda *a: ({}, {}))
    monkeypatch.setattr(extract.managed_clues, 'scan_managed_apk', lambda *a: ('complete:0', []))
    output = tmp_path / 'reports'
    status, records = extract.process_one_apk(str(apk), 'aapt', 'jadx', 'test', 1, False,
                                               sdk_inventory_dir=str(output), sdk_catalog=str(catalog_path))
    assert status.startswith('ok:0') and records == [] and calls == [1]
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    report = inv.report_path(output, digest)
    data = json.loads(report.read_text())
    assert data['apk_sha256'] == digest and data['source_coverage'] == 'fresh_jadx_tree'
    assert data['detected_sdks'][0]['id'] == 'sdk'
    assert inv.report_is_current(report, digest, catalog_path)
    catalog_path.write_text(json.dumps(catalog, indent=2))
    assert not inv.report_is_current(report, digest, catalog_path)


def test_checkpoint_inventory_without_cache_marks_source_absent(tmp_path, catalog, monkeypatch):
    apk = tmp_path / 'sample.apk'
    with zipfile.ZipFile(apk, 'w') as archive:
        archive.writestr('classes.dex', b'dummy')
    catalog_path = tmp_path / 'catalog.json'
    catalog_path.write_text(json.dumps(catalog))
    monkeypatch.setattr(inv.predecompiled_cache, 'find_predecompiled', lambda *a, **k: None)
    monkeypatch.setattr(inv.predecompiled_nonjava, 'find_sidecar', lambda *a: None)
    path = inv.write_checkpoint_inventory(apk, tmp_path / 'reports', catalog_path, 'old', ())
    report = json.loads(path.read_text())
    assert report['source_coverage'] == 'no_jadx_source'
    assert report['source_files_scanned'] == 0
    assert inv.report_is_current(path, hashlib.sha256(apk.read_bytes()).hexdigest(), catalog_path)


def test_new_or_changed_cache_invalidates_checkpoint_inventory(tmp_path, catalog, monkeypatch):
    path = tmp_path / 'report.json'
    catalog_path = tmp_path / 'catalog.json'
    catalog_path.write_text(json.dumps(catalog))
    report = {'schema_version': 1, 'apk_sha256': 'a' * 64,
              'catalog_sha256': inv.sha256_file(catalog_path),
              'inputs': {'sources': None}, 'source_cache_metadata': None}
    path.write_text(json.dumps(report))
    monkeypatch.setattr(inv.predecompiled_cache, 'read_meta', lambda _: {'status': 'ok', 'created': 'new'})
    assert inv.report_is_current(path, 'a' * 64, catalog_path, None)
    assert not inv.report_is_current(path, 'a' * 64, catalog_path, '/cache.tar.xz')
    report['inputs']['sources'] = '/cache.tar.xz'
    report['source_cache_metadata'] = {'status': 'partial', 'created': 'old'}
    path.write_text(json.dumps(report))
    assert not inv.report_is_current(path, 'a' * 64, catalog_path, '/cache.tar.xz')
    report['source_cache_metadata'] = {'status': 'ok', 'created': 'new'}
    path.write_text(json.dumps(report))
    assert inv.report_is_current(path, 'a' * 64, catalog_path, '/cache.tar.xz')


def test_cli_resume_adds_inventory_without_reprocessing(tmp_path, catalog, monkeypatch):
    apk = tmp_path / 'sample.apk'
    with zipfile.ZipFile(apk, 'w') as archive:
        archive.writestr('classes.dex', b'dummy')
    catalog_path = tmp_path / 'catalog.json'
    catalog_path.write_text(json.dumps(catalog))
    output = tmp_path / 'clues.json'
    argv = [str(apk), '--output', str(output), '--member-uuids-yaml', '',
            '--curated-clues', '', '--progress-interval', '0']
    monkeypatch.setattr(extract, 'find_aapt', lambda: '/fake/aapt')
    monkeypatch.setattr(extract, 'find_jadx', lambda: '/fake/jadx')
    monkeypatch.setattr(extract, 'load_member_uuids', lambda *a: {})
    monkeypatch.setattr(extract, 'load_curated_clues_uuids', lambda *a: set())
    monkeypatch.setattr(extract, 'process_one_apk', lambda *a, **k: ('ok:0', []))
    assert extract.main(argv) == 0
    monkeypatch.setattr(extract, 'process_one_apk', lambda *a, **k: pytest.fail('reprocessed checkpoint'))
    monkeypatch.setattr(inv.predecompiled_cache, 'find_predecompiled', lambda *a, **k: None)
    monkeypatch.setattr(inv.predecompiled_nonjava, 'find_sidecar', lambda *a: None)
    reports = tmp_path / 'reports'
    assert extract.main(argv + ['--sdk-inventory-dir', str(reports), '--sdk-catalog', str(catalog_path)]) == 0
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    assert json.loads(inv.report_path(reports, digest).read_text())['source_coverage'] == 'no_jadx_source'


def test_summary_groups_across_apks_and_reports_host_collisions(tmp_path, catalog):
    uuid = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
    paths = []
    for index, package in enumerate(('com.example.sdk', 'com.example.sdk', 'org.other.app')):
        root = tmp_path / str(index)
        (root / 'sources').mkdir(parents=True)
        (root / 'sources' / 'X.java').write_text(f'package {package};\nString X = "{uuid}";\n')
        report = inv.inventory(catalog, root)
        report.update({'apk_sha256': str(index) * 64, 'catalog_sha256': 'a' * 64, 'source_coverage': 'ok'})
        path = tmp_path / f'{index}.json'
        path.write_text(json.dumps(report))
        paths.append(path)
    result = summary.summarize(paths)
    assert len(result['sdk_groups']) == 1 and len(result['sdk_groups'][0]['apks']) == 2
    assert len(result['sdk_host_or_cross_sdk_overlaps'][uuid]) == 3
    changed = json.loads(paths[-1].read_text())
    changed['catalog_sha256'] = 'b' * 64
    paths[-1].write_text(json.dumps(changed))
    with pytest.raises(ValueError, match='same catalog'):
        summary.summarize(paths)


def test_summary_only_reports_library_repetition_across_apks(tmp_path, catalog):
    payload = b'known library'
    reports = []
    for index in range(2):
        apk = tmp_path / f'{index}.apk'
        with zipfile.ZipFile(apk, 'w') as archive:
            archive.writestr('assemblies/example.ble.dll', payload)
        report = inv.inventory(catalog, None, apk)
        report.update({'apk_sha256': str(index) * 64, 'catalog_sha256': 'a' * 64})
        path = tmp_path / f'{index}.json'
        path.write_text(json.dumps(report))
        reports.append(path)
    assert not summary.summarize(reports[:1])['repeated_library_sha256']
    digest = hashlib.sha256(payload).hexdigest()
    assert len(summary.summarize(reports)['repeated_library_sha256'][digest]) == 2


def test_kubi_catalog_fingerprint_detects_obfuscated_sdk_only_with_all_markers(tmp_path):
    source = tmp_path / 'sources' / 'x' / 'a.java'
    source.parent.mkdir(parents=True)
    markers = ["2A001800-2803-2801-2800-1D9FF2D5C442",
               "00009141-0000-1000-8000-00805F9B34FB",
               "0000E10A-0000-1000-8000-00805F9B34FB"]
    catalog = inv.load_catalog(inv.DEFAULT_CATALOG)
    source.write_text('package x;\n' + '\n'.join(markers[:2]))
    assert not any(s['id'] == 'revolve_robotics_kubi' for s in inv.inventory(catalog, tmp_path)['detected_sdks'])
    source.write_text('package x;\n' + '\n'.join(markers))
    matches = [s for s in inv.inventory(catalog, tmp_path)['detected_sdks'] if s['id'] == 'revolve_robotics_kubi']
    assert len(matches) == 1
    assert matches[0]['indicators'][0]['kind'] == 'java_content_markers'
