import importlib.util
from pathlib import Path
import pytest

def load():
    spec=importlib.util.spec_from_file_location('ps_windows_policy',Path(__file__).resolve().parents[1]/'packaging'/'windows_policy.py')
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def test_clean_java_search_paths():
    m=load()
    path=r'C:\Python;C:\hostedtoolcache\windows\Java_Temurin-Hotspot_jdk\17\x64\bin;C:\custom\java17\bin;C:\Windows\System32'
    assert m.clean_path(path,[r'C:\custom\java17'])==r'C:\Python;C:\Windows\System32'

def test_remove_only_app_local_system_runtime(tmp_path):
    m=load();payload=tmp_path/'dist';internal=payload/'_internal';internal.mkdir(parents=True)
    names=['api-ms-win-crt-runtime-l1-1-0.dll','api-ms-win-core-file-l1-1-0.dll','ucrtbase.dll','VCRUNTIME140.dll','python312.dll']
    for name in names: (internal/name).write_bytes(b'dummy')
    assert len(m.remove_local_ucrt(payload))==3
    assert sorted(p.name for p in internal.iterdir())==['VCRUNTIME140.dll','python312.dll']
    assert m.remove_local_ucrt(payload)==[]

def test_provenance_rejects_incidental_sources():
    m=load()
    for row in [{'path':'_internal/ucrtbase.dll'},{'path':'_internal/other.dll','source_path':r'C:\Java_Temurin-Hotspot_jdk\bin\other.dll'}]:
        with pytest.raises(ValueError): m.verify_provenance({'files':[row]})
    m.verify_provenance({'files':[{'path':'_internal/VCRUNTIME140.dll','source_path':r'C:\Python\vcruntime140.dll'}]})
