"""Cloudflare integration tests use injected offline signing keys, never a tunnel."""
import json
import time
import pytest
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from connectivity import AccessConfig, AccessGate
from database import Database
from security import HASHER, provision
from runserver import create_app

@pytest.fixture
def edge(tmp_path):
    config=AccessConfig('app.example.com','sample','a'*64)
    private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    key=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
    key.update(kid='current',alg='RS256',use='sig')
    store=Database(tmp_path)
    with store.connect() as db:
        db.execute('INSERT INTO users(name,password,role,mfa) VALUES(?,?,?,?)',('owner',HASHER.hash('owner test password'),'Owner','test-mfa'))
    provision(store,'member','long test password','Member')
    return config, private, {'keys':[key]}, store

def token(config,private,subject='edge-user'):
    now=int(time.time())
    return jwt.encode({'iss':config.issuer,'aud':[config.audience],'sub':subject,'iat':now-2,'exp':now+60},private,algorithm='RS256',headers={'kid':'current'})

def test_key_cache_and_failure(edge):
    config,private,keys,_=edge
    now=[100]; calls=[]
    def fetch(c):
        calls.append(c)
        if len(calls)>1: raise OSError('offline')
        return keys
    gate=AccessGate(config,fetch=fetch,clock=lambda:now[0])
    assert gate.verify(token(config,private))['sub']=='edge-user'
    assert gate.verify(token(config,private))['sub']=='edge-user'
    assert len(calls)==1
    now[0]+=301
    with pytest.raises(jwt.InvalidTokenError): gate.verify(token(config,private))
    with pytest.raises(jwt.InvalidTokenError): gate.verify(token(config,private))
    assert len(calls)==2

def test_access_required_and_sessions(edge):
    pytest.importorskip('flask')
    config,private,keys,store=edge
    client=create_app(store,access_gate=AccessGate(config,fetch=lambda c:keys)).test_client()
    base='https://app.example.com'
    assert client.get('/health',base_url=base).status_code==403
    assert client.get('/health',base_url=base,headers={'CF-Access-Jwt-Assertion':'forged'}).status_code==403
    header={'CF-Access-Jwt-Assertion':token(config,private)}
    assert client.get('/health',base_url=base,headers=header).status_code==200
    assert client.get('/health',base_url='http://localhost:8000',headers=header).status_code in (400,403)
    assert client.get('/api/files',base_url=base,headers=header).status_code==401
    r=client.get('/api/session',base_url=base,headers=header)
    assert 'Secure' in r.headers['Set-Cookie']
    h=dict(header,Origin=base,**{'X-CSRF-Token':r.json['csrf']})
    assert client.post('/api/login',base_url=base,headers=dict(h,Origin='https://evil.example.com'),json={}).status_code==403
    assert client.post('/api/login',base_url=base,headers=h,json={'name':'member','password':'long test password'}).status_code==200
    assert client.get('/api/files',base_url=base,headers=header).status_code==200
    assert client.get('/api/files',base_url=base).status_code==403
    other={'CF-Access-Jwt-Assertion':token(config,private,'other-user')}
    assert client.get('/api/files',base_url=base,headers=other).status_code==401
    assert client.get('/api/files',base_url=base,headers=header).status_code==401
