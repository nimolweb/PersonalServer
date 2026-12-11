import os
import subprocess
import sys
from pathlib import Path
import pytest
from database import Database
from localstate import DataLease,DataBusyError,preferences,save_preferences
from manager import Manager
from security import HASHER

def test_cross_process_lease(tmp_path):
    code="import sys; from localstate import DataLease,DataBusyError; p=DataLease(sys.argv[1]);\ntry: p.acquire()\nexcept DataBusyError: sys.exit(23)\np.release()"
    with DataLease(tmp_path):
        with pytest.raises(DataBusyError): DataLease(tmp_path).acquire()
        result=subprocess.run([sys.executable,'-c',code,str(tmp_path)],cwd=Path(__file__).resolve().parents[1],timeout=15)
        assert result.returncode==23
    result=subprocess.run([sys.executable,'-c',code,str(tmp_path)],cwd=Path(__file__).resolve().parents[1],timeout=15)
    assert result.returncode==0

def test_preferences_and_quota(tmp_path):
    db=Database(tmp_path)
    assert preferences(db)=={'port':8000,'theme':'system','quota_mib':250}
    assert save_preferences(db,8088,'dark',32)['quota_mib']==32
    assert preferences(Database(tmp_path))=={'port':8088,'theme':'dark','quota_mib':32}
    with pytest.raises(ValueError): save_preferences(db,80,'dark',32)
    with pytest.raises(ValueError): save_preferences(db,8088,'dark',251)
    with (db.files/('a'*48)).open('wb') as f: f.truncate(17*1024*1024)
    with pytest.raises(ValueError): save_preferences(db,8088,'light',16)

def test_desktop_exclusive_and_admin_enrollment(tmp_path,monkeypatch):
    pyotp=pytest.importorskip('pyotp')
    db=Database(tmp_path)
    with db.connect() as conn:
        conn.execute('INSERT INTO users(name,password,role,mfa) VALUES(?,?,?,?)',('owner',HASHER.hash('owner test password'),'Owner','test-secret'))
    m=Manager(tmp_path,exclusive=True)
    try:
        with pytest.raises(DataBusyError): Manager(tmp_path,exclusive=True)
        assert m.save_settings(8088,'dark',128)['ok']
        assert m.status()['address']=='http://127.0.0.1:8088'
        key=m.begin_admin()['key']
        assert m.finish_admin('admin','admin strong password','mismatch',pyotp.TOTP(key).now()).get('error')
        assert m.finish_admin('admin','admin strong password','admin strong password',pyotp.TOTP(key).now())['ok']
        assert db.one("SELECT role FROM users WHERE name='admin'")['role']=='Administrator'
        assert m.finish_admin('admin2','admin strong password','admin strong password',pyotp.TOTP(key).now()).get('error')
        key=m.begin_admin()['key']
        m._pending_admin=(key,0)
        assert m.finish_admin('admin2','admin strong password','admin strong password',pyotp.TOTP(key).now()).get('error')
    finally: m._lease.release()

def test_http_quota_setting(tmp_path):
    pytest.importorskip('flask')
    from runserver import create_app
    from security import provision
    db=Database(tmp_path)
    with db.connect() as conn:
        conn.execute('INSERT INTO users(name,password,role,mfa) VALUES(?,?,?,?)',('owner',HASHER.hash('owner test password'),'Owner','test-secret'))
    provision(db,'member','member test password','Member')
    save_preferences(db,8000,'system',16)
    client=create_app(db).test_client(); base='http://localhost:8000'
    csrf=client.get('/api/session',base_url=base).json['csrf']
    assert client.post('/api/login',base_url=base,headers={'Origin':base,'X-CSRF-Token':csrf},json={'name':'member','password':'member test password'}).status_code==200
    csrf=client.get('/api/session',base_url=base).json['csrf']
    assert client.post('/api/uploads',base_url=base,headers={'Origin':base,'X-CSRF-Token':csrf},json={'name':'large.pdf','size':17*1024*1024,'fingerprint':'a'*64}).status_code==413
