import hashlib
import pytest
from database import Database
from security import HASHER, provision
from storage import CHUNK, used_bytes, prune

@pytest.fixture
def app_clients(tmp_path):
    pytest.importorskip('flask')
    from runserver import create_app
    store=Database(tmp_path)
    with store.connect() as db:
        db.execute('INSERT INTO users(name,password,role,mfa) VALUES(?,?,?,?)',('owner',HASHER.hash('owner test password'),'Owner','test-secret'))
    provision(store,'alice','alice test password','Member')
    provision(store,'bob','bobby test password','Member')
    app=create_app(store)
    base='http://localhost:8000'
    def client(name,password):
        c=app.test_client()
        csrf=c.get('/api/session',base_url=base).json['csrf']
        assert c.post('/api/login',base_url=base,json={'name':name,'password':password},headers={'Origin':base,'X-CSRF-Token':csrf}).status_code==200
        headers={'Origin':base,'X-CSRF-Token':c.get('/api/session',base_url=base).json['csrf']}
        def call(method,path,**kw): return c.open(path,method=method,base_url=base,headers=headers,**kw)
        return call
    return store,client('alice','alice test password'),client('bob','bobby test password')

def test_resume_and_isolation(app_clients):
    store,a,b=app_clients
    data=b'%PDF-'+b'x'*CHUNK
    info={'name':'sample.pdf','size':len(data),'fingerprint':hashlib.sha256(data).hexdigest()}
    initial=a('POST','/api/uploads',json=info)
    assert initial.status_code==201
    uid=initial.json['id']; path='/api/uploads/'+uid
    assert b('GET','/api/uploads').json==[]
    assert b('PUT',path+'/0',data=data[:CHUNK],content_type='application/octet-stream').status_code==404
    assert b('DELETE',path).status_code==404
    assert a('PUT',path+'/1',data=data[:CHUNK],content_type='application/octet-stream').status_code==409
    assert a('PUT',path+'/0',data=data[:CHUNK],content_type='application/octet-stream').json['received']==CHUNK
    assert a('POST','/api/uploads',json=info).json['received']==CHUNK
    assert a('PUT',path+'/0',data=data[:CHUNK],content_type='application/octet-stream').status_code==200
    assert a('POST',path+'/finish',json={}).status_code==409
    assert a('PUT',path+'/'+str(CHUNK),data=data[CHUNK:],content_type='application/octet-stream').status_code==200
    result=a('POST',path+'/finish',json={})
    assert result.status_code==200
    assert a('GET',result.json['url']).data==data
    assert b('GET',result.json['url']).status_code==404
    assert a('POST',path+'/finish',json={}).status_code==200
    assert a('GET','/api/uploads').json==[]
    assert (store.files/uid).read_bytes()==data

def test_hash_failure_and_expiry(app_clients):
    store,a,_=app_clients
    data=b'%PDF-test'
    info={'name':'bad.pdf','size':len(data),'fingerprint':'0'*64}
    uid=a('POST','/api/uploads',json=info).json['id']; path='/api/uploads/'+uid
    assert a('PUT',path+'/0',data=data,content_type='application/octet-stream').status_code==200
    assert a('POST',path+'/finish',json={}).status_code==422
    assert not (store.files/uid).exists()
    with store.connect() as db:
        assert used_bytes(store,db)==len(data)
        db.execute('UPDATE uploads SET touched=0')
        prune(db)
        assert used_bytes(store,db)==0
        assert not db.execute('SELECT 1 FROM upload_chunks').fetchone()
