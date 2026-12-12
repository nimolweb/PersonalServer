import importlib.util
from pathlib import Path

def load():
    path=Path(__file__).resolve().parents[1]/'packaging'/'native_evidence.py'
    spec=importlib.util.spec_from_file_location('ps_native_evidence',path)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m

def test_source_correlation_and_extensionless_binary(tmp_path):
    m=load()
    source=tmp_path/'libexample.so';source.write_bytes(b'\x7fELFfixture')
    other=tmp_path/'other';other.mkdir()
    second=other/source.name;second.write_bytes(b'\x7fELFother')
    toc=tmp_path/'Analysis-00.toc'
    toc.write_text(repr([('one/libexample.so',str(source),'BINARY'),('two/libexample.so',str(second),'EXTENSION')]))
    index=m.sources(toc)
    assert m.source_match('_internal/one/libexample.so',index)[0]==str(source.resolve())
    assert m.source_match('_internal/libexample.so',index)[0] is None
    assert m.native_candidate(source)
    bare=tmp_path/'binary';bare.write_bytes(b'\x7fELFfixture')
    assert m.native_candidate(bare)
    txt=tmp_path/'file.txt';txt.write_text('ordinary text')
    assert not m.native_candidate(txt)

def test_exact_dpkg_ownership(monkeypatch):
    m=load()
    def fake(*args):
        if args[-1]=='/usr/lib/libx.so': return 'libx:amd64: /usr/lib/libx.so\nunrelated: /usr/lib/libx.so.extra\n'
        return 'libx:amd64: /lib/libx.so\n'
    monkeypatch.setattr(m,'command',fake)
    assert m.dpkg_owner('/usr/lib/libx.so')==['libx:amd64']
