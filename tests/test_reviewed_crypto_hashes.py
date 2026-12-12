import importlib.util
from pathlib import Path
import pytest

def test_reviewed_crypto_hashes_reject_missing_and_exclude_untested():
    spec=importlib.util.spec_from_file_location('ps_hash_inputs',Path(__file__).resolve().parents[1]/'packaging'/'hash_inputs.py')
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    approved=sorted(m.REVIEWED_CRYPTO_HASHES)
    record={'files':[{'sha256':h} for h in approved+['a'*64]]}
    assert m.selected_hashes('cryptography','51.0.1',record)==approved
    with pytest.raises(ValueError,match='missing or changed'):
        m.selected_hashes('cryptography','51.0.1',{'files':record['files'][1:]})
