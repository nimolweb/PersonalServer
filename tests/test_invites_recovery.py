import time
import pytest
from database import Database
from security import (HASHER, create_invitation, redeem_invitation, list_invitations,
    revoke_invitation, replace_recovery_codes, login, identity, reset_account)

@pytest.fixture
def store(tmp_path):
    db=Database(tmp_path)
    with db.connect() as conn:
        conn.execute('INSERT INTO users(name,password,role,mfa) VALUES(?,?,?,?)',('owner',HASHER.hash('owner test password'),'Owner','test-secret'))
    return db

def test_invites_bound_expire_and_revoke(store):
    with pytest.raises(ValueError): create_invitation(store,'admin','Administrator',1)
    with pytest.raises(ValueError): create_invitation(store,'owner2','Owner',1)
    invite=create_invitation(store,'alice','Viewer',1)
    assert 'token' not in list_invitations(store)[0]
    assert store.one('SELECT digest FROM invitations')['digest']!=invite['token']
    assert not redeem_invitation(store,invite['token'],'short')
    assert redeem_invitation(store,invite['token'],'alice test password')
    assert not redeem_invitation(store,invite['token'],'other test password')
    assert store.one("SELECT role FROM users WHERE name='alice'")['role']=='Viewer'
    second=create_invitation(store,'bob','Member',1)
    revoke_invitation(store,second['id'])
    assert not redeem_invitation(store,second['token'],'bobby test password')
    third=create_invitation(store,'bob','Member',1)
    with store.connect() as db: db.execute('UPDATE invitations SET expires=0')
    assert not redeem_invitation(store,third['token'],'bobby test password')

def test_recovery_single_use_and_rotation(store,monkeypatch):
    monkeypatch.setattr('security.check_totp',lambda secret,code: 100 if code=='111111' else 101 if code=='222222' else None)
    codes=replace_recovery_codes(store,'owner','owner test password','111111')
    assert len(set(codes))==8
    assert codes[0]!=store.one('SELECT digest FROM recovery_codes')['digest']
    assert login(store,'owner','wrong password',codes[0]) is None
    first=login(store,'owner','owner test password',codes[0])
    assert identity(store,first)
    assert login(store,'owner','owner test password',codes[0]) is None
    second=login(store,'owner','owner test password',codes[1])
    assert identity(store,second) and not identity(store,first)
    fresh=replace_recovery_codes(store,'owner','owner test password','222222')
    assert not identity(store,second)
    assert login(store,'owner','owner test password',codes[2]) is None
    assert login(store,'owner','owner test password',fresh[0])

def test_http_invitation_requires_csrf(store):
    pytest.importorskip('flask')
    from runserver import create_app
    invite=create_invitation(store,'alice','Member',1)
    c=create_app(store).test_client(); base='http://localhost:8000'
    data={'token':invite['token'],'password':'alice test password','role':'Owner'}
    assert c.post('/api/invitations/redeem',base_url=base,json=data).status_code==403
    csrf=c.get('/api/session',base_url=base).json['csrf']
    headers={'Origin':base,'X-CSRF-Token':csrf}
    assert c.post('/api/invitations/redeem',base_url=base,json=data,headers=headers).status_code==201
    assert store.one("SELECT role FROM users WHERE name='alice'")['role']=='Member'
    assert c.post('/api/invitations/redeem',base_url=base,json=data,headers=headers).status_code==400

def test_backup_does_not_resurrect_recovery_codes_or_invitations(store,tmp_path,monkeypatch):
    from backup import export_backup,restore_backup
    monkeypatch.setattr('security.check_totp',lambda *_:100)
    codes=replace_recovery_codes(store,'owner','owner test password','111111')
    invite=create_invitation(store,'alice','Member',1)
    # Keep backup and restore paths outside the dedicated data root.
    output=tmp_path.parent/(tmp_path.name+'-credentials.psb')
    target=tmp_path.parent/(tmp_path.name+'-restored')
    export_backup(store.root,output,'backup recovery test password')
    restore_backup(output,target,'backup recovery test password')
    restored=Database(target)
    assert restored.one('SELECT 1 FROM recovery_codes') is None
    assert restored.one('SELECT 1 FROM invitations') is None
    assert store.one('SELECT 1 FROM recovery_codes')
    assert store.one('SELECT 1 FROM invitations')

def test_owner_password_confirmation(tmp_path):
    pyotp=pytest.importorskip('pyotp')
    from manager import Manager
    m=Manager(tmp_path)
    key=m.begin_setup()['key']
    password='test owner long password'
    assert m.finish_setup('owner',password,pyotp.TOTP(key).now(),'wrong')['error']
    assert not m.status()['owner']
    assert m.finish_setup('owner',password,pyotp.TOTP(key).now(),password)['ok']
