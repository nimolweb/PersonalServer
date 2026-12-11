"""Real bundled WebView smoke test, local disposable data, no external traffic."""
import tempfile
import time
from pathlib import Path

def run_gui_check():
    import webview
    from manager import Manager,ROOT
    with tempfile.TemporaryDirectory() as tmp:
        m=Manager(Path(tmp)/'private',exclusive=True)
        w=webview.create_window('Personal Server GUI test',str(ROOT/'desktop'/'index.html'),
                                js_api=m,width=900,height=680)
        m._window=w
        outcome=[]
        def verify():
            try:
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
                outcome.append(True)
            except Exception as exc:
                outcome.append(exc)
            finally:
                w.destroy()
        try: webview.start(verify,debug=False)
        finally:
            m.stop()
            m._lease.release()
        if outcome!=[True]: raise RuntimeError('Native GUI smoke test failed: '+str(outcome))
        print('Native WebView GUI smoke test passed (local-only).')
