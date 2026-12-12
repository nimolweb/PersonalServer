import pytest
from pathlib import Path
from manager import Manager,ROOT
from desktop_origin import create_desktop_app

def test_private_desktop_capability_and_csrf(tmp_path):
    pytest.importorskip('flask')
    m=Manager(tmp_path)
    token='test-capability-not-used-in-production'
    app=create_desktop_app(m,ROOT/'desktop',token)
    app.config['DESKTOP_HOST']='127.0.0.1:12345'
    c=app.test_client()
    base='http://127.0.0.1:12345'
    path='/'+token
    headers={'Origin':base,'X-PS-Desktop':'1'}
    page=c.get(path+'/index.html',base_url=base)
    assert page.status_code==200
    assert 'unsafe-eval' not in page.headers['Content-Security-Policy']
    assert page.headers['Referrer-Policy']=='no-referrer'
    assert c.get('/index.html',base_url=base).status_code==404
    assert c.get(path+'/index.html',base_url='http://evil.test:12345').status_code==403
    assert c.get(path+'/gui-test.js',base_url=base).status_code==404
    assert c.get(path+'/server.sqlite3',base_url=base).status_code==404
    assert c.post(path+'/api/status',base_url=base,json=[]).status_code==403
    assert c.post(path+'/api/status',base_url=base,json=[],headers={'Origin':'http://evil.test','X-PS-Desktop':'1'}).status_code==403
    assert c.post(path+'/api/_store',base_url=base,json=[],headers=headers).status_code==404
    assert c.post(path+'/api/gui_totp',base_url=base,json=[],headers=headers).status_code==404
    assert c.post(path+'/api/status',base_url=base,json=[],headers=headers).json['mode']=='local'
    assert c.post(path+'/api/save_settings',base_url=base,json=[8088,'dark',32],headers=headers).json['ok']
    assert m.settings()['port']==8088
    assert c.post(path+'/api/status',base_url=base,json={'unexpected':True},headers=headers).status_code==400

def test_reject_proxies_and_other_origins(tmp_path):
    pytest.importorskip('flask')
    token='test-only-capability'
    m=Manager(tmp_path)
    app=create_desktop_app(m,ROOT/'desktop',token)
    app.config['DESKTOP_HOST']='127.0.0.1:12345'
    c=app.test_client()
    base='http://127.0.0.1:12345'
    path='/'+token
    assert c.get(path+'/index.html',base_url=base,headers={'Sec-Fetch-Site':'none'}).status_code==200
    assert c.get(path+'/index.html',base_url=base,headers={'Sec-Fetch-Site':'cross-site'}).status_code==403
    assert c.get(path+'/app.js',base_url=base,headers={'Origin':'http://127.0.0.1:8000'}).status_code==403
    for proxy in ('Forwarded','X-Forwarded-Proto','X-Forwarded-Port','CF-Ray','Via','X-Real-IP'):
        assert c.get(path+'/index.html',base_url=base,headers={proxy:'test'}).status_code==403
    assert c.get(path+'/index.html?extra=1',base_url=base).status_code==404
    assert c.get(path+'/index.html',base_url=base,environ_overrides={'REMOTE_ADDR':'192.0.2.1'}).status_code==403
    headers={'Origin':base,'X-PS-Desktop':'1','Sec-Fetch-Site':'same-origin'}
    assert c.post(path+'/api/status',base_url=base,json=[],headers=headers).status_code==200
    assert c.post(path+'/api/status',base_url=base,json=[],headers=dict(headers,**{'Sec-Fetch-Site':'same-site'})).status_code==403
    assert c.options(path+'/api/status',base_url=base,headers=headers).status_code==403
    assert c.post(path+'/api/status',base_url=base,data='['+' '*65536+']',content_type='application/json',headers=headers).status_code==413
    assert not c.get(path+'/not-an-asset',base_url=base).headers.get('Access-Control-Allow-Origin')

def test_actual_loopback_listener_limits(tmp_path):
    pytest.importorskip('flask')
    pytest.importorskip('waitress')
    import http.client
    from urllib.parse import urlsplit
    from desktop_origin import DesktopOrigin
    origin=DesktopOrigin(Manager(tmp_path),ROOT/'desktop')
    url=urlsplit(origin.url)
    base='http://'+url.netloc
    endpoint=url.path.rsplit('/',1)[0]+'/api/status'
    def call(body,extra=None):
        c=http.client.HTTPConnection(url.hostname,url.port,timeout=5)
        try:
            headers={'Origin':base,'X-PS-Desktop':'1','Content-Type':'application/json'}
            headers.update(extra or {})
            c.request('POST',endpoint,body=body,headers=headers)
            r=c.getresponse()
            r.read()
            return r.status
        finally: c.close()
    try:
        assert url.hostname=='127.0.0.1'
        assert call('[]')==200
        assert call('[]',{'X-Forwarded-For':'192.0.2.1'})==403
        assert call('['+' '*65536+']')==413
        assert call('[]',{'Host':'evil.test'})==403
    finally: origin.close()
