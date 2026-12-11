import time
import pytest
from database import Database
from security import provision, login, identity, revoke, permits, can_read, check_password

def setup(tmp_path):
    store=Database(tmp_path)
    # Fixture only: insert Owner with a mock hash. Production setup requires MFA.
    from security import HASHER
    with store.connect() as db:
        db.execute("INSERT INTO users(name,password,role,mfa) VALUES(?,?,?,?)",('owner',HASHER.hash('test owner secret password'),'Owner','test-mfa'))
    return store

def test_permissions_deny_unknown():
    assert not permits('Guest','upload')
    assert not permits('Viewer','upload')
    assert not permits('Unknown','read')
    assert permits('Member','upload')

def test_owner_required(tmp_path):
    with pytest.raises(ValueError): provision(Database(tmp_path),'member','long test password','Member')

def test_mfa_required(tmp_path):
    with pytest.raises(ValueError): provision(Database(tmp_path),'owner','long test password','Owner')

def test_password_and_session(tmp_path):
    store=setup(tmp_path)
    provision(store,'member','long test password','Member')
    assert not check_password(store.one("SELECT password FROM users WHERE name='member'")['password'],'bad')
    token=login(store,'member','long test password','')
    assert token and identity(store,token)['role']=='Member'
    assert store.one('SELECT digest FROM sessions')['digest']!=token
    revoke(store,token)
    assert identity(store,token) is None

def test_cross_user_access():
    assert can_read({'id':1,'role':'Member'},{'owner':1})
    assert not can_read({'id':1,'role':'Member'},{'owner':2})
    assert can_read({'id':1,'role':'Owner'},{'owner':2})
    assert not can_read(None,{'owner':1})

def test_suspension(tmp_path):
    store=setup(tmp_path);provision(store,'member','long test password','Member');token=login(store,'member','long test password','')
    with store.connect() as db: db.execute("UPDATE users SET active=0 WHERE name='member'")
    assert identity(store,token) is None

def test_sql_input(tmp_path):
    store=setup(tmp_path)
    assert login(store,"' OR 1=1 --",'long test password','') is None

def test_duplicate_account(tmp_path):
    store=setup(tmp_path);provision(store,'member','long test password','Member')
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError): provision(store,'MEMBER','long test password','Member')
