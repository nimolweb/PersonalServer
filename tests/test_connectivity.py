import time
import json
import pytest
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from connectivity import AccessConfig, hostname, validate_access

@pytest.fixture(scope='module')
def keys():
    private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    key=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()));key.update(kid='current',alg='RS256',use='sig')
    return private, {'keys':[key]}

@pytest.fixture
def config(): return AccessConfig('app.example.com','sample','a'*64)

@pytest.mark.parametrize('bad',['http://example.com','app.example.com:443','localhost','127.0.0.1','*.example.com','a..com','x.local','a.com/path','a.com\n'])
def test_bad_domain(bad):
    with pytest.raises(ValueError): hostname(bad)

def test_preview(config):
    assert config.preview()['public_enabled'] is False
    assert config.preview()['network_verified'] is False
    assert config.preview()['origin']=='http://127.0.0.1:8000'

@pytest.mark.parametrize('team,aud,port',[('a.com','a'*64,8000),('a','bad',8000),('a','a'*64,True),('a','a'*64,80)])
def test_config_rejects(team,aud,port):
    with pytest.raises(ValueError): AccessConfig('app.example.com',team,aud,port)

def token(config,private,**claims):
    data={'iss':config.issuer,'aud':[config.audience],'sub':'user','iat':int(time.time())-2,'exp':int(time.time())+60}
    data.update(claims)
    return jwt.encode(data,private,algorithm='RS256',headers={'kid':'current'})

def test_valid_signature(config,keys):
    private,jwks=keys
    assert validate_access(token(config,private),config,jwks)['sub']=='user'

@pytest.mark.parametrize('change',[{'aud':['wrong']},{'iss':'https://other.cloudflareaccess.com'},{'exp':1},{'iat':4102444800},{'sub':None}])
def test_invalid_claims(config,keys,change):
    private,jwks=keys
    with pytest.raises(jwt.InvalidTokenError): validate_access(token(config,private,**change),config,jwks)

def test_forged(config,keys):
    private,jwks=keys
    forged=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    with pytest.raises(jwt.InvalidTokenError): validate_access(token(config,forged),config,jwks)
    with pytest.raises(jwt.InvalidTokenError): validate_access(token(config,private),config,{'keys':[]})
    with pytest.raises(jwt.InvalidTokenError): validate_access(token(config,private),config,{'keys':jwks['keys']*2})
    with pytest.raises(jwt.InvalidTokenError): validate_access(jwt.encode({'sub':'user'},'x'*32,algorithm='HS256',headers={'kid':'current'}),config,jwks)
