import pytest
pyotp=pytest.importorskip('pyotp')
from database import Database
from security import provision, login, identity

def test_owner_mfa_and_replay(tmp_path,monkeypatch):
    import security
    now=1800000000
    monkeypatch.setattr(security.time,'time',lambda: now)
    secret=pyotp.random_base32(); totp=pyotp.TOTP(secret)
    store=Database(tmp_path)
    provision(store,'owner','test owner password', 'Owner',secret,totp.at(now))
    assert login(store,'owner','test owner password',totp.at(now)) is None
    now+=30
    assert login(store,'owner','test owner password','not-code') is None
    code=totp.at(now)
    token=login(store,'owner','test owner password',code)
    assert token and identity(store,token)['role']=='Owner'
    assert login(store,'owner','test owner password',code) is None
