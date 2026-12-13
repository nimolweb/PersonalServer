"""Phase 6.1: offline connectivity regression checks, no real cloudflared."""
import io
import json
import os
import threading
import time
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from connectivity import AccessConfig, AccessGate, validate_access
from tunnel import Tunnel, validate_token_file
from privatefs import windows_private


@pytest.fixture(scope='module')
def signing():
    cfg = AccessConfig('app.example.com', 'sample', 'a'*64)
    def pair(kid):
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
        key.update(kid=kid, alg='RS256', use='sig')
        return private, key
    return cfg, pair('first'), pair('second')


def assertion(cfg, pair, **changes):
    private, key = pair
    now = int(time.time())
    claims = dict(iss=cfg.issuer, aud=[cfg.audience], sub='offline-user', iat=now-1, exp=now+120)
    claims.update(changes)
    return jwt.encode(claims, private, algorithm='RS256', headers={'kid':key['kid']})


@pytest.mark.parametrize('change', [{'sub':''}, {'sub':'x'*257}, {'exp':[]},
                                  {'iat':'1'}, {'iat':1, 'exp':1}])
def test_claims_fail_closed(signing, change):
    cfg, first, _ = signing
    with pytest.raises(jwt.InvalidTokenError):
        validate_access(assertion(cfg, first, **change), cfg, {'keys':[first[1]]})


def test_key_rotation_bounded_and_outage(signing):
    cfg, first, second = signing
    clock = [100]
    current = [{'keys':[first[1]]}]
    calls = []
    def fetch(config):
        assert config == cfg
        calls.append(config)
        if current[0] is None:
            raise OSError('simulated outage')
        return current[0]
    gate = AccessGate(cfg, fetch=fetch, clock=lambda:clock[0])
    assert gate.verify(assertion(cfg, first))['sub'] == 'offline-user'
    current[0] = {'keys':[second[1]]}
    for _ in range(3):
        with pytest.raises(jwt.InvalidTokenError):
            gate.verify(assertion(cfg, second))
    assert len(calls) == 1
    clock[0] += 301
    assert gate.verify(assertion(cfg, second))['sub'] == 'offline-user'
    with pytest.raises(jwt.InvalidTokenError):
        gate.verify(assertion(cfg, first))
    current[0] = None
    clock[0] += 301
    for _ in range(3):
        with pytest.raises(jwt.InvalidTokenError):
            gate.verify(assertion(cfg, second))
    assert len(calls) == 3
    clock[0] += 16
    current[0] = {'keys':[second[1]]}
    assert gate.verify(assertion(cfg, second))['sub'] == 'offline-user'
    assert len(calls) == 4


def test_bad_key_sets_and_critical_header(signing):
    cfg, first, _ = signing
    token = assertion(cfg, first)
    for keys in ({'keys':[first[1]]*33}, {'keys':[dict(first[1], d='private')]},
                 {'keys':[dict(first[1], n='broken')]}, {'keys':[None]}):
        with pytest.raises(jwt.InvalidTokenError):
            validate_access(token, cfg, keys)
    token = jwt.encode({'sub':'user'}, first[0], algorithm='RS256',
                       headers={'kid':'first','crit':['unsupported'],'unsupported':True})
    gate = AccessGate(cfg, fetch=lambda _:pytest.fail('Invalid header triggered a key fetch'))
    with pytest.raises(jwt.InvalidTokenError):
        gate.verify(token)


class Child:
    def __init__(self, output=''):
        self.stdout = io.StringIO(output)
        self.code = None
    def poll(self): return self.code
    def terminate(self): self.code = 0
    def wait(self, timeout): return self.code
    def kill(self): self.code = -9


def eventually(predicate, seconds=5):
    end = time.monotonic()+seconds
    while time.monotonic() < end:
        if predicate(): return
        time.sleep(.02)
    pytest.fail('Simulated lifecycle timed out')


def test_quick_url_and_origin_loss(tmp_path, monkeypatch):
    monkeypatch.setenv('TUNNEL_TOKEN', 'never-inherit')
    monkeypatch.setenv('CF_TEST', 'never-inherit')
    monkeypatch.setenv('CLOUDFLARED_TEST', 'never-inherit')
    alive = threading.Event()
    child = Child('https://bad.trycloudflare.com@evil.example\n'
                  'https://bad.trycloudflare.com?foo\n'
                  'prefixhttps://bad.trycloudflare.com\n'
                  '| https://correct.trycloudflare.com |\n')
    calls = []
    def launch(cmd, **kw):
        calls.append((cmd, kw))
        return child
    tunnel = Tunnel(launch=launch, locate=lambda _:str(tmp_path/'cloudflared'))
    with pytest.raises(ValueError):
        tunnel.start('quick', 8000, True, origin_alive=alive.is_set)
    assert not calls
    alive.set()
    try:
        tunnel.start('quick', 8000, True, origin_alive=alive.is_set)
        eventually(lambda:tunnel.quick_host()=='correct.trycloudflare.com')
        assert all(name not in calls[0][1]['env'] for name in ('TUNNEL_TOKEN','CF_TEST','CLOUDFLARED_TEST'))
        alive.clear()
        assert not tunnel.active()
        assert tunnel.quick_host() is None
        assert tunnel.status()['public_url'] is None
        eventually(lambda:child.poll() is not None)
    finally:
        tunnel.stop()


def token_file(tmp_path):
    p = tmp_path/'cloudflare.token'
    p.write_text('synthetic-only', encoding='utf-8')
    p.chmod(0o600)
    windows_private(p, True)
    return p


def test_named_token_revalidated_on_retry(tmp_path, signing):
    cfg, _, _ = signing
    p = token_file(tmp_path)
    children = []
    def launch(cmd, **kw):
        assert cmd[-2:] == ['--token-file',str(p)]
        assert 'synthetic-only' not in ' '.join(cmd)
        child = Child()
        children.append(child)
        return child
    tunnel = Tunnel(launch=launch, locate=lambda _:str(tmp_path/'cloudflared'))
    try:
        tunnel.start('named', 8000, True, cfg, p, retries=3, origin_alive=lambda:True)
        children[0].code = 1
        eventually(lambda:tunnel.status()['retrying'])
        p.unlink()
        eventually(lambda:not tunnel.status()['retrying'])
        assert len(children) == 1
        assert not tunnel.active()
        assert tunnel.status()['public_url'] is None
    finally:
        tunnel.stop()


def test_token_path_rejections(tmp_path):
    p = token_file(tmp_path)
    assert validate_token_file(p) == p
    with pytest.raises(ValueError):
        validate_token_file(Path('cloudflare.token'))
    p.write_bytes(b'')
    with pytest.raises(ValueError):
        validate_token_file(p)
    p.write_bytes(b'x'*16385)
    with pytest.raises(ValueError):
        validate_token_file(p)
    p.write_bytes(b'synthetic-only')
    if os.name != 'nt':
        p.chmod(0o644)
        with pytest.raises(ValueError):
            validate_token_file(p)
        p.chmod(0o600)
        link = tmp_path/'hardlink'
        os.link(p, link)
        with pytest.raises(ValueError):
            validate_token_file(p)
        link.unlink()
        link.symlink_to(p)
        with pytest.raises(ValueError):
            validate_token_file(link)


@pytest.mark.parametrize('header', ['Via','X-Real-IP','X-Forwarded-Proto',
                                   'CF-Visitor','CF-Connecting-IP','Forwarded'])
def test_local_proxy_header_presence(tmp_path, header):
    from database import Database
    from runserver import create_app
    client = create_app(Database(tmp_path)).test_client()
    base = 'http://127.0.0.1:8000'
    assert client.get('/health',base_url=base).status_code == 200
    assert client.get('/health',base_url=base,headers={header:''}).status_code == 403
    assert client.get('/health',base_url=base,headers={header:'simulated'}).status_code == 403


def test_named_listener_denies_when_process_stops(tmp_path, signing):
    from database import Database
    from runserver import create_app
    cfg, first, _ = signing
    alive = threading.Event()
    gate = AccessGate(cfg,fetch=lambda _:{'keys':[first[1]]})
    client = create_app(Database(tmp_path),access_gate=gate,tunnel_active=alive.is_set).test_client()
    headers = {'CF-Access-Jwt-Assertion':assertion(cfg, first)}
    base = 'https://app.example.com'
    assert client.get('/health',base_url=base,headers=headers).status_code == 403
    alive.set()
    assert client.get('/health',base_url=base,headers=headers).status_code == 200
    alive.clear()
    assert client.get('/health',base_url=base,headers=headers).status_code == 403


def test_backup_excludes_tunnel_token(tmp_path):
    from backup import export_backup, restore_backup
    from database import Database
    root = tmp_path/'private'
    Database(root)
    token_file(root)
    output = tmp_path/'offline.psb'
    export_backup(root,output,'disposable backup password')
    restored = tmp_path/'restore'
    restore_backup(output,restored,'disposable backup password')
    assert not (restored/'cloudflare.token').exists()
    assert (root/'cloudflare.token').read_text() == 'synthetic-only'
