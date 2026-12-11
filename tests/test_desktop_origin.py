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
