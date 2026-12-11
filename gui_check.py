"""Real bundled WebView smoke test, local disposable data, no external traffic."""
import tempfile
import time
import socket
import json
from urllib.request import urlopen
from pathlib import Path

def run_gui_check():
    import webview
    from manager import Manager,ROOT,start_desktop_webview
    with tempfile.TemporaryDirectory() as tmp:
        m=Manager(Path(tmp)/'private',exclusive=True)
        w=webview.create_window('Personal Server GUI test',str(ROOT/'desktop'/'index.html'),
                                js_api=m,width=900,height=680)
        m._window=w
        outcome=[]
        def verify():
            try:
                if not w.events.loaded.wait(45): raise RuntimeError('Bundled WebView page did not load')
                def wait_for(script):
                    deadline=time.monotonic()+20
                    while time.monotonic()<deadline:
                        if w.evaluate_js(script): return
                        time.sleep(0.2)
                    raise RuntimeError('Desktop GUI assertion timed out')
                wait_for("document.getElementById('state').textContent==='Stopped' && !!document.getElementById('saved-port').value")
                assert w.evaluate_js("document.getElementById('setup').hidden===false && document.getElementById('start').disabled")
                assert w.evaluate_js("typeof window.pywebview.api._store==='undefined' && typeof window.pywebview.api.status==='function'")
                assert w.evaluate_js("!!document.querySelector('link[rel=stylesheet]').sheet")
                w.evaluate_js("document.getElementById('saved-port').value='8088';document.getElementById('saved-theme').value='dark';document.getElementById('saved-quota').value='32';document.querySelector('#settings-form button').click();true")
                wait_for("document.documentElement.classList.contains('dark') && document.getElementById('message').textContent==='Settings saved.'")
                assert m.settings()=={'port':8088,'theme':'dark','quota_mib':32}
                assert w.evaluate_js("document.getElementById('scan-status').textContent.includes('Disabled')")
                assert not m.status()['running']
                import pyotp
                w.evaluate_js("document.getElementById('begin').click();true")
                wait_for("document.getElementById('key').textContent.length>=16")
                key=w.evaluate_js("document.getElementById('key').textContent")
                password='disposable GUI test password'
                values={'name':'testowner','password':password,'owner-confirm':password,'code':pyotp.TOTP(key).now()}
                w.evaluate_js("for(const [id,value] of Object.entries("+json.dumps(values)+"))document.getElementById(id).value=value;document.querySelector('#create button').click();true")
                wait_for("document.getElementById('setup').hidden && !document.getElementById('start').disabled")
                with socket.socket() as s:
                    s.bind(('127.0.0.1',0))
                    port=s.getsockname()[1]
                if port<1024: raise RuntimeError('Invalid ephemeral port')
                w.evaluate_js("document.getElementById('port').value="+str(port)+";document.getElementById('start').click();true")
                wait_for("document.getElementById('state').textContent==='Running'")
                with urlopen(f'http://127.0.0.1:{port}/health',timeout=5) as response:  # nosec B310: fixed loopback URL
                    assert json.load(response)=={'mode':'local','status':'ok'}
                w.evaluate_js("document.getElementById('stop').click();true")
                wait_for("document.getElementById('state').textContent==='Stopped'")
                assert not m.status()['running']
                assert m.status()['mode']=='local'
                outcome.append(True)
            except Exception as exc:
                outcome.append(exc)
            finally:
                w.destroy()
        try: start_desktop_webview(verify)
        finally:
            m.stop()
            m._lease.release()
        if outcome!=[True]: raise RuntimeError('Native GUI smoke test failed: '+str(outcome))
        print('Native WebView GUI smoke test passed (local-only).')
