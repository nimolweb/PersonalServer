import pytest
from cryptography.fernet import InvalidToken
from backup import export_backup, restore_backup
from database import Database
from security import HASHER, provision, login, identity, set_account_active, revoke_account

PASSWORD='backup test password 2026'
def prepared(tmp_path):
    store=Database(tmp_path/'source')
    with store.connect() as db:
        db.execute('INSERT INTO users(name,password,role,mfa) VALUES(?,?,?,?)',('owner',HASHER.hash('owner test password'),'Owner','test-mfa'))
    provision(store,'member','member test password','Member')
    return store

def test_revocation_and_reenable(tmp_path):
    store=prepared(tmp_path); token=login(store,'member','member test password','')
    set_account_active(store,'member',False)
    assert identity(store,token) is None
    assert login(store,'member','member test password','') is None
    set_account_active(store,'member',True)
    assert identity(store,token) is None
    token=login(store,'member','member test password','')
    assert identity(store,token)
    revoke_account(store,'member'); assert identity(store,token) is None

def test_owner_protected(tmp_path):
    store=prepared(tmp_path)
    with pytest.raises(ValueError): set_account_active(store,'owner',False)

def test_backup_round_trip(tmp_path):
    store=prepared(tmp_path); token=login(store,'member','member test password','')
    file_id='a'*48; payload=b'private file test'
    (store.files/file_id).write_bytes(payload)
    with store.connect() as db:
        db.execute('INSERT INTO files VALUES(?,?,?,?)',(file_id,2,'test.pdf',len(payload)))
    output=tmp_path/'backup.psb'; export_backup(store.root,output,PASSWORD)
    assert b'private file test' not in output.read_bytes()
    dest=tmp_path/'restored'; restore_backup(output,dest,PASSWORD)
    new=Database(dest)
    assert (new.files/file_id).read_bytes()==payload
    assert identity(new,token) is None
    assert new.one('SELECT name FROM users WHERE id=2')['name']=='member'
    assert identity(store,token) is not None
    with pytest.raises(ValueError): restore_backup(output,dest,PASSWORD)
    with pytest.raises(FileExistsError): export_backup(store.root,output,PASSWORD)

def test_backup_tampering(tmp_path):
    store=prepared(tmp_path); output=tmp_path/'backup.psb'; export_backup(store.root,output,PASSWORD)
    with pytest.raises(InvalidToken): restore_backup(output,tmp_path/'wrong','wrong test password 123')
    blob=bytearray(output.read_bytes()); blob[-10]^=1; output.write_bytes(blob)
    with pytest.raises(InvalidToken): restore_backup(output,tmp_path/'tampered',PASSWORD)
    assert not (tmp_path/'tampered').exists()

def test_missing_file_fails_backup(tmp_path):
    store=prepared(tmp_path)
    with store.connect() as db: db.execute('INSERT INTO files VALUES(?,?,?,?)',('b'*48,2,'test.pdf',1))
    output=tmp_path/'backup.psb'
    with pytest.raises(ValueError): export_backup(store.root,output,PASSWORD)
    assert not output.exists()

def test_unsupported_schema(tmp_path):
    store=prepared(tmp_path)
    with store.connect() as db: db.execute('PRAGMA user_version=99')
    with pytest.raises(ValueError): Database(store.root)
