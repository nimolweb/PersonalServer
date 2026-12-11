import io
import pytest
from database import Database
from security import HASHER, provision, login, identity, permits, set_custom_role, can_read

@pytest.fixture
def store(tmp_path):
    db=Database(tmp_path)
    with db.connect() as conn:
        conn.execute('INSERT INTO users(name,password,role,mfa) VALUES(?,?,?,?)',('owner',HASHER.hash('owner test password'),'Owner','test-secret'))
    provision(db,'alice','alice test password','Member')
    provision(db,'bob','bobby test password','Viewer')
    return db

def test_custom_roles_and_revocation(store):
    role=set_custom_role(store,'Reader',True,False,False)
    assert permits(role,'read',store)
    assert not permits(role,'upload',store)
    assert not permits(role,'read_all',store)
    assert not permits(role,'audit',store)
    provision(store,'customreader','reader test password',role)
    token=login(store,'customreader','reader test password',None)
    assert identity(store,token)['role']==role
    set_custom_role(store,'Reader',True,True,False)
    assert not identity(store,token)
    assert permits(role,'upload',store)
    with pytest.raises(ValueError): set_custom_role(store,'Invalid',False,True,False)

def test_shared_file_access(store):
    alice=store.one("SELECT id FROM users WHERE name='alice'")['id']
    bob=store.one("SELECT id FROM users WHERE name='bob'")['id']
    ident='a'*48
    with store.connect() as db:
        db.execute('INSERT INTO files VALUES(?,?,?,?)',(ident,alice,'file.pdf',10))
    f=store.one('SELECT * FROM files WHERE id=?',(ident,))
    user={'id':bob,'role':'Viewer'}
    assert not can_read(user,f,store)
    with store.connect() as db: db.execute('INSERT INTO file_shares VALUES(?,?)',(ident,bob))
    assert can_read(user,f,store)
    with store.connect() as db: db.execute('DELETE FROM file_shares WHERE file_id=?',(ident,))
    assert not can_read(user,f,store)

def test_http_file_share(store):
    pytest.importorskip('flask')
    from runserver import create_app
    app=create_app(store)
    a,b=app.test_client(),app.test_client()
    base='http://localhost:8000'
    def signin(client,name,password):
        csrf=client.get('/api/session',base_url=base).json['csrf']
        assert client.post('/api/login',base_url=base,json={'name':name,'password':password},headers={'Origin':base,'X-CSRF-Token':csrf}).status_code==200
        return {'Origin':base,'X-CSRF-Token':client.get('/api/session',base_url=base).json['csrf']}
    ah=signin(a,'alice','alice test password')
    bh=signin(b,'bob','bobby test password')
    result=a.post('/api/upload',base_url=base,headers=ah,data={'file':(io.BytesIO(b'%PDF-test'),'test.pdf')})
    assert result.status_code==200
    url=result.json['url']
    endpoint='/api/files/'+url.rsplit('/',1)[-1]+'/share'
    assert b.get(url,base_url=base).status_code==404
    assert b.post(endpoint,base_url=base,headers=bh,json={'name':'alice','allow':True}).status_code==403
    assert a.post(endpoint,base_url=base,headers=ah,json={'name':'bob','allow':True}).status_code==200
    assert b.get(url,base_url=base).status_code==200
    assert len(b.get('/api/files',base_url=base).json)==1
    assert a.post(endpoint,base_url=base,headers=ah,json={'name':'bob','allow':False}).status_code==200
    assert b.get(url,base_url=base).status_code==404
