import io
import pytest
from database import Database
from security import HASHER, provision
from manager import Manager
from runserver import valid_file

def test_media_signatures():
    assert valid_file('.gif',b'GIF89a')
    assert valid_file('.wav',b'RIFF0000WAVE')
    assert valid_file('.webp',b'RIFF0000WEBP')
    assert valid_file('.mp4',b'\x00\x00\x00\x10ftypabcdefgh')
    assert valid_file('.ogg',b'OggS')
    assert not valid_file('.exe',b'MZ')
    assert not valid_file('.wav',b'RIFF0000WEBP')

def test_ssh_guide(tmp_path,monkeypatch):
    store=Database(tmp_path)
    monkeypatch.setattr('manager.Database',lambda:store)
    m=Manager()
    assert m.ssh_guide('ssh.example.com','operator',22)['route']=='ssh://127.0.0.1:22'
    assert m.ssh_guide('ssh.example.com','root;bad',22).get('error')
    assert m.ssh_guide('ssh.example.com/evil','operator',22).get('error')
    assert m.backup_data('long password example','long password example').get('error')
    assert m.restore_data('long password example',True).get('error')

def test_delete_authorization(tmp_path):
    pytest.importorskip('flask')
    from runserver import create_app
    db=Database(tmp_path)
    with db.connect() as conn:
        conn.execute('INSERT INTO users(name,password,role,mfa) VALUES(?,?,?,?)',('owner',HASHER.hash('owner test password'),'Owner','test-secret'))
    provision(db,'alice','alice test password','Member')
    provision(db,'bob','bobby test password','Member')
    a,b=create_app(db).test_client(),create_app(db).test_client()
    base='http://localhost:8000'
    def signin(client,name,password):
        csrf=client.get('/api/session',base_url=base).json['csrf']
        assert client.post('/api/login',base_url=base,json={'name':name,'password':password},headers={'Origin':base,'X-CSRF-Token':csrf}).status_code==200
        return {'Origin':base,'X-CSRF-Token':client.get('/api/session',base_url=base).json['csrf']}
    ah=signin(a,'alice','alice test password'); bh=signin(b,'bob','bobby test password')
    upload=a.post('/api/upload',base_url=base,headers=ah,data={'file':(io.BytesIO(b'%PDF-test'),'test.pdf')})
    assert upload.status_code==200
    url=upload.json['url']; ident=url.rsplit('/',1)[-1]; endpoint='/api/files/'+ident
    assert a.post(endpoint+'/share',base_url=base,headers=ah,json={'name':'bob','allow':True}).status_code==200
    assert b.get(url,base_url=base).status_code==200
    assert b.delete(endpoint,base_url=base,headers=bh).status_code==404
    assert a.delete(endpoint,base_url=base,headers=ah).status_code==200
    assert b.get(url,base_url=base).status_code==404
    assert not (db.files/ident).exists()
    assert not db.one('SELECT 1 FROM file_shares WHERE file_id=?',(ident,))

def test_desktop_backup_restore_dialogs(tmp_path,monkeypatch):
    import sys
    from types import SimpleNamespace
    from pathlib import Path
    store=Database(tmp_path/'data')
    with store.connect() as db:
        db.execute('INSERT INTO users(name,password,role,mfa) VALUES(?,?,?,?)',('owner',HASHER.hash('owner test password'),'Owner','test-secret'))
    provision(store,'member','member test password','Member')
    monkeypatch.setattr('manager.Database',lambda root=None:store if root is None else Database(root))
    monkeypatch.setitem(sys.modules,'webview',SimpleNamespace(FileDialog=SimpleNamespace(SAVE=1,OPEN=2,FOLDER=3)))
    m=Manager()
    backup=tmp_path/'safe.psb'
    chosen=[(str(backup),),(str(backup),),(str(tmp_path),)]
    m._window=SimpleNamespace(create_file_dialog=lambda *args,**kw:chosen.pop(0))
    password='test backup long password'
    assert m.backup_data(password,password)['ok']
    assert backup.exists()
    assert m.restore_data(password,False).get('error')
    assert m.restore_data(password,True)['ok']
    assert m._store.root!=store.root
    assert store.path.exists()
    assert m._store.one("SELECT name FROM users WHERE name='member'")['name']=='member'

def test_backup_excludes_pending_chunks(tmp_path):
    from backup import export_backup,restore_backup
    store=Database(tmp_path/'data')
    with store.connect() as db:
        db.execute('INSERT INTO users(name,password,role,mfa) VALUES(?,?,?,?)',('owner',HASHER.hash('owner test password'),'Owner','test-secret'))
        db.execute('INSERT INTO uploads(id,owner,name,size,fingerprint,received,touched) VALUES(?,?,?,?,?,?,?)',('a'*48,1,'test.pdf',5,'b'*64,5,0))
        db.execute('INSERT INTO upload_chunks VALUES(?,?,?)',('a'*48,0,b'%PDF-'))
    output=tmp_path/'backup.psb'; restored=tmp_path/'restore'
    export_backup(store.root,output,'long backup test password')
    restore_backup(output,restored,'long backup test password')
    db=Database(restored)
    assert db.one('SELECT 1 FROM uploads') is None
    assert db.one('SELECT 1 FROM upload_chunks') is None
    assert store.one('SELECT 1 FROM uploads')
