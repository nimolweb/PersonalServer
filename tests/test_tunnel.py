import io
import threading
from pathlib import Path
import pytest
from tunnel import Tunnel
from connectivity import AccessConfig

class FakeChild:
    def __init__(self):
        self.stdout=io.StringIO('https://sample-name.trycloudflare.com\ncontinued output\n')
        self.code=None
    def poll(self): return self.code
    def terminate(self): self.code=0
    def wait(self,timeout): return self.code
    def kill(self): self.code=-9

def test_quick_lifecycle(tmp_path):
    calls=[]
    child=FakeChild()
    def launch(cmd,**kw):
        calls.append((cmd,kw)); return child
    t=Tunnel(launch=launch,locate=lambda _:str(tmp_path/'cloudflared'))
    with pytest.raises(ValueError): t.start('quick',8000)
    assert not calls
    t.start('quick',8000,True)
    t._reader.join(timeout=2)
    assert t.quick_host()=='sample-name.trycloudflare.com'
    assert t.status()['network_verified'] is False
    assert calls[0][1]['shell'] is False
    assert calls[0][0][-1]=='http://127.0.0.1:8000'
    with pytest.raises(ValueError): t.start('quick',8000,True)
    t.stop()
    assert t.quick_host() is None
    assert not t.status()['process_running']

def test_named_requires_private_token(tmp_path):
    calls=[]
    t=Tunnel(launch=lambda cmd,**kw:(calls.append(cmd) or FakeChild()),locate=lambda _:str(tmp_path/'cloudflared'))
    cfg=AccessConfig('app.example.com','sample','a'*64)
    with pytest.raises(ValueError): t.start('named',8000,True,cfg,tmp_path/'missing')
    token=tmp_path/'cloudflare.token'
    token.write_text('example-only-token')
    token.chmod(0o600)
    t.start('named',8000,True,cfg,token)
    assert calls[0][-2:]==['--token-file',str(token)]
    assert 'example-only-token' not in ' '.join(calls[0])
    assert t.status()['public_url']=='https://app.example.com'
    t.stop()

def test_quick_origin_fails_closed(tmp_path):
    pytest.importorskip('flask')
    from database import Database
    from runserver import create_app
    host=[None]
    client=create_app(Database(tmp_path),quick_origin=lambda:host[0]).test_client()
    assert client.get('/health',base_url='https://sample.trycloudflare.com').status_code==403
    host[0]='sample.trycloudflare.com'
    assert client.get('/health',base_url='http://localhost:8000').status_code==403
    assert client.get('/api/files',base_url='https://sample.trycloudflare.com').status_code==401
    result=client.get('/api/session',base_url='https://sample.trycloudflare.com')
    assert 'Secure' in result.headers['Set-Cookie']
    assert client.post('/api/login',base_url='https://sample.trycloudflare.com',headers={'Origin':'https://evil.example','X-CSRF-Token':result.json['csrf']},json={}).status_code==403
    host[0]=None
    assert client.get('/health',base_url='https://sample.trycloudflare.com').status_code==403

def test_process_exit_closes_quick_origin(tmp_path):
    child=FakeChild()
    t=Tunnel(launch=lambda cmd,**kw:child,locate=lambda _:str(tmp_path/'cloudflared'))
    t.start('quick',8000,True)
    t._reader.join(timeout=2)
    assert t.quick_host()
    child.code=1
    assert t.quick_host() is None
    assert t.status()['public_url'] is None
    t.stop()
