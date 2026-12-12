import importlib.util
import json
import os
from pathlib import Path

def load(name):
    p=Path(__file__).resolve().parents[1]/'packaging'/f'{name}.py'
    s=importlib.util.spec_from_file_location('ps_'+name,p)
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

def test_frozen_metadata_and_hashes(tmp_path):
    m=load('frozen_inventory')
    payload=tmp_path/'dist';payload.mkdir()
    meta=payload/'example-1.0.dist-info';meta.mkdir()
    (meta/'METADATA').write_text('Name: example\nVersion: 1.0\n')
    (payload/'example.dll').write_bytes(b'fixture')
    evidence=tmp_path/'evidence';evidence.mkdir()
    (evidence/'licenses.json').write_text('[]')
    import pytest
    with pytest.raises(ValueError,match='Unexpected frozen component'):
        m.reconcile(payload,evidence)
    report=json.loads((evidence/'frozen-reconciliation.json').read_text())
    assert report['unexpected_components'][0]['name']=='example'
    assert report['native_file_candidates']==1
    assert len(json.loads((evidence/'frozen-files.json').read_text()))==2

def test_normalized_archive_metadata(tmp_path):
    m=load('build')
    folder=tmp_path/'PersonalServer';folder.mkdir()
    file=folder/'example.txt';file.write_text('fixture')
    for fn,ext in [(m.portable_zip,'.zip'),(m.linux_tar,'.tar.gz')]:
        dest=tmp_path/('output'+ext)
        fn(folder,dest);first=dest.read_bytes()
        os.utime(file,(1700000000,1700000000))
        fn(folder,dest)
        assert dest.read_bytes()==first

def test_hash_lock_digest_rejects_drift(tmp_path):
    import hashlib
    import pytest
    m=load('hash_inputs')
    manifest=tmp_path/'digests.txt'
    records=[]
    for filename in m.LOCKS:
        name=filename.replace('.lock.txt','.hash.txt')
        (tmp_path/name).write_bytes(b'fixture\n')
        records.append(hashlib.sha256(b'fixture\n').hexdigest()+'  '+name+'\n')
    manifest.write_text(''.join(records))
    m.verify_lock_digests(tmp_path,manifest)
    (tmp_path/'requirements.hash.txt').write_bytes(b'changed\n')
    with pytest.raises(ValueError,match='hash set changed'):
        m.verify_lock_digests(tmp_path,manifest)

def test_observed_vendored_metadata(tmp_path):
    m=load('frozen_inventory')
    payload=tmp_path/'dist'
    meta=payload/'setuptools'/'_vendor'/'importlib_metadata-8.7.1.dist-info'
    meta.mkdir(parents=True)
    (meta/'METADATA').write_text('Name: importlib-metadata\nVersion: 8.7.1\nLicense: Apache-2.0\n')
    evidence=tmp_path/'evidence';evidence.mkdir()
    (evidence/'licenses.json').write_text('[]')
    r=m.reconcile(payload,evidence)
    assert r['additional_component_review'][0]['provenance']=='setuptools vendor metadata'
    assert (evidence/'frozen-extra-audit.txt').read_text()=='importlib-metadata==8.7.1\n'
    assert not r['unexpected_components']
