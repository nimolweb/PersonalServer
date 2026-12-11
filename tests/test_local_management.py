import pytest
from database import Database
from security import HASHER, provision, login, identity, reset_account
from manager import Manager

@pytest.fixture
def store(tmp_path):
    store=Database(tmp_path)
    with store.connect() as db: db.execute('INSERT INTO users(name,password,role,mfa) VALUES(?,?,?,?)',('owner',HASHER.hash('owner test password'),'Owner','test-secret'))
    provision(store,'member','long test password','Member')
    return store

def test_reset_revokes_and_preserves_role(store):
    old=login(store,'member','long test password',None)
    assert old
    reset_account(store,'member','another long password')
    assert not identity(store,old)
    assert not login(store,'member','long test password',None)
    new=login(store,'member','another long password',None)
    assert identity(store,new)['role']=='Member'

def test_no_privileged_mfa_bypass(store):
    with pytest.raises(ValueError): reset_account(store,'owner','another long password')
    with pytest.raises(ValueError): reset_account(store,'owner','another long password','test-secret','123456')

def test_desktop_bridge_scope(store,monkeypatch):
    monkeypatch.setattr('manager.Database',lambda:store)
    m=Manager()
    assert not any(not name.startswith('_') for name in vars(m))
    assert set(m.users()[0])=={'name','role','active'}
    assert m.account_action('owner','suspend').get('error')
    assert m.account_action('member','execute').get('error')
    assert m.account_action('member','suspend')['ok']
    assert m.account_action('member','enable')['ok']
    assert m.account_action('member','revoke')['ok']
    assert m.domain_preview('app.example.com','team','a'*64,8000)['public_enabled'] is False


def test_desktop_provisioning(store,monkeypatch):
    monkeypatch.setattr('manager.Database',lambda:store)
    m=Manager()
    assert m.create_member('viewer2','a strong test password','Viewer')['ok']
    assert m.create_member('viewer2','a strong test password','Viewer').get('error')
    assert m.create_member('admin2','a strong test password','Administrator').get('error')
    assert m.create_member('owner2','a strong test password','Owner').get('error')
    assert identity(store,login(store,'viewer2','a strong test password',None))['role']=='Viewer'
