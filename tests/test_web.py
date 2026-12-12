import io
import pytest
pytest.importorskip('flask')
from database import Database
from runserver import create_app
from security import HASHER, provision

BASE='http://localhost:8000'
@pytest.fixture
def client(tmp_path):
    store=Database(tmp_path)
    with store.connect() as db: db.execute('INSERT INTO users(name,password,role,mfa) VALUES(?,?,?,?)',('owner',HASHER.hash('long test owner password'),'Owner','test-mfa'))
    provision(store,'member','long test password','Member')
    return create_app(store).test_client()

def test_no_proxy(client):
    assert client.get('/health',base_url=BASE,headers={'CF-Ray':'test'}).status_code==403

def test_guest_denied(client):
    assert client.get('/api/files',base_url=BASE).status_code==401
    assert client.get('/visitors',base_url=BASE).status_code==401

def test_csrf(client):
    assert client.post('/api/login',base_url=BASE,json={}).status_code==403

def test_upload(client):
    csrf=client.get('/api/session',base_url=BASE).json['csrf']
    assert client.post('/api/login',base_url=BASE,headers={'Origin':BASE,'X-CSRF-Token':csrf},json={'name':'member','password':'long test password'}).status_code==200
    csrf=client.get('/api/session',base_url=BASE).json['csrf']
    h={'Origin':BASE,'X-CSRF-Token':csrf}
    assert client.post('/api/upload',base_url=BASE,headers=h,data={'file':(io.BytesIO(b'bad'),'bad.exe')}).status_code==415
    r=client.post('/api/upload',base_url=BASE,headers=h,data={'file':(io.BytesIO(b'%PDF-test'),'test.pdf')})
    assert r.status_code==200
    assert client.get(r.json['url'],base_url=BASE).status_code==200
    assert client.get('/visitors',base_url=BASE).status_code==403
