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
    report=m.reconcile(payload,evidence)
    assert report['unlocked_components'][0]['name']=='example'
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
