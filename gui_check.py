"""Real WebView smoke test with disposable data; no external traffic or eval."""
import tempfile
import socket
import json
from queue import Queue
from urllib.request import urlopen
from pathlib import Path

# Native run_js executes the supplied trusted test script directly. evaluate_js
# wraps its input in eval(), which strict WebKit CSP intentionally rejects.
SETUP_JS = r"""
(async()=>{
 const el=id=>document.getElementById(id);
 const wait=async (predicate)=>{
   for(let i=0;i<200;i++){if(predicate())return;await new Promise(r=>setTimeout(r,100));}
   throw Error('UI assertion timed out');
 };
 const check=(value,label)=>{if(!value)throw Error(label);};
 let api;
 try{
   await wait(()=>window.pywebview&&window.pywebview.api&&el('state').textContent==='Stopped'&&el('saved-port').value);
   api=window.pywebview.api;
   check(!el('setup').hidden&&el('start').disabled,'Initial setup state');
   check(typeof api._store==='undefined'&&typeof api.status==='function','Bridge scope');
   check(!!document.querySelector('link[rel=stylesheet]').sheet,'Bundled CSS');
   el('saved-port').value='8088';el('saved-theme').value='dark';el('saved-quota').value='32';
   document.querySelector('#settings-form button').click();
   await wait(()=>document.documentElement.classList.contains('dark')&&el('message').textContent==='Settings saved.');
   await wait(()=>el('scan-status').textContent.includes('Disabled'));
   el('begin').click();
   await wait(()=>el('key').textContent.length>=16);
   el('name').value='testowner';el('password').value='disposable GUI test password';el('owner-confirm').value=el('password').value;
   el('code').value=await api.gui_totp(el('key').textContent);
   document.querySelector('#create button').click();
   await wait(()=>el('setup').hidden&&!el('start').disabled);
   el('port').value=String(TEST_PORT);el('start').click();
   await wait(()=>el('state').textContent==='Running');
   await api.gui_report('running');
 }catch(e){
   if(window.pywebview&&window.pywebview.api)await window.pywebview.api.gui_report('failed: '+e.message);
 }
})()
"""
STOP_JS = r"""
(async()=>{
 document.getElementById('stop').click();
 for(let i=0;i<200;i++){
   if(document.getElementById('state').textContent==='Stopped'){
     await window.pywebview.api.gui_report('stopped');return;
   }
   await new Promise(r=>setTimeout(r,100));
 }
 await window.pywebview.api.gui_report('failed: stop timed out');
})()
"""

def run_gui_check():
    import webview
    import pyotp
    from manager import Manager, ROOT, start_desktop_webview

    class TestManager(Manager):
        # Test-only methods are never attached to the production window.
        def gui_totp(self,key):
            return pyotp.TOTP(key).now()
        def gui_report(self,message):
            self._reports.put(str(message)[:200])
            return True

    with tempfile.TemporaryDirectory() as tmp:
        m=TestManager(Path(tmp)/'private',exclusive=True)
        m._reports=Queue()
        w=webview.create_window('Personal Server GUI test',str(ROOT/'desktop'/'index.html'),
                                js_api=m,width=900,height=680)
        m._window=w
        outcome=[]
        def verify():
            try:
                if not w.events.loaded.wait(45): raise RuntimeError('Bundled WebView page did not load')
                with socket.socket() as s:
                    s.bind(('127.0.0.1',0))
                    port=s.getsockname()[1]
                if port<1024: raise RuntimeError('Invalid ephemeral port')
                w.run_js(SETUP_JS.replace('TEST_PORT',str(port)))
                stage=m._reports.get(timeout=45)
                if stage!='running': raise RuntimeError(stage)
                assert m.settings()=={'port':8088,'theme':'dark','quota_mib':32}
                with urlopen(f'http://127.0.0.1:{port}/health',timeout=5) as response:  # nosec B310: fixed loopback URL
                    assert json.load(response)=={'mode':'local','status':'ok'}
                w.run_js(STOP_JS)
                stage=m._reports.get(timeout=25)
                if stage!='stopped': raise RuntimeError(stage)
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
