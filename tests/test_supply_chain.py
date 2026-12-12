import importlib.util
from pathlib import Path
import os

def load(name):
    path=Path(__file__).resolve().parents[1]/'packaging'/f'{name}.py'
    spec=importlib.util.spec_from_file_location('ps_'+name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

def test_source_repeatable(tmp_path):
    source=load('source')
    root=tmp_path/'src';root.mkdir()
    file=root/'README.md';file.write_text('test')
    output=tmp_path/'test.zip'
    source.source_zip(root,output); first=output.read_bytes()
    os.utime(file,(1700000000,1700000000))
    source.source_zip(root,output)
    assert output.read_bytes()==first

def test_locks_are_exact():
    inv=load('inventory')
    backend=inv.read_lock(inv.ROOT/'requirements-backend.lock.txt')
    runtime=inv.read_lock(inv.ROOT/'requirements.lock.txt')
    tools=inv.read_lock(inv.ROOT/'requirements-tools.lock.txt')
    assert set(backend)<=set(runtime)
    assert 'pywebview' in runtime and 'pytest' in tools
    assert all(str(req.specifier).startswith('==') for req in [*runtime.values(),*tools.values()])
