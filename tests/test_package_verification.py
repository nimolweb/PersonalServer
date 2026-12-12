import hashlib
import importlib.util
from pathlib import Path
import pytest

spec=importlib.util.spec_from_file_location('package_verify',Path(__file__).resolve().parents[1]/'packaging'/'verify.py')
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

def make_packages(tmp_path):
    root=tmp_path/'packages'
    for i,name in enumerate(sorted(module.EXPECTED)):
        folder=root/str(i); folder.mkdir(parents=True)
        raw=name.encode()
        (folder/name).write_bytes(raw)
        (folder/'SHA256SUMS.txt').write_text(hashlib.sha256(raw).hexdigest()+'  '+name+'\n')
    return root

def test_verify_all(tmp_path):
    root=make_packages(tmp_path)
    assert set(module.verify(root,tmp_path/'verified'))==module.EXPECTED
    assert len((tmp_path/'verified'/'SHA256SUMS.txt').read_text().splitlines())==6

def test_verify_tampering(tmp_path):
    root=make_packages(tmp_path)
    name=sorted(module.EXPECTED)[0]
    (root/'0'/name).write_bytes(b'changed')
    with pytest.raises(ValueError,match='Checksum mismatch'): module.verify(root,tmp_path/'verified')

def test_verify_missing(tmp_path):
    root=make_packages(tmp_path)
    (root/'0'/'SHA256SUMS.txt').unlink()
    with pytest.raises(ValueError,match='Missing required'): module.verify(root,tmp_path/'verified')
