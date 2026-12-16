"""Real desktop GUI smoke test with a test-only page script, no eval."""
import tempfile
import socket
import json
import threading
from queue import Queue
from urllib.request import urlopen
from pathlib import Path

GUI_JS = r"""
(async()=>{
 const el=id=>document.getElementById(id);
 const wait=async (predicate)=>{
   for(let i=0;i<200;i++){if(await predicate())return;await new Promise(r=>setTimeout(r,100));}
   throw Error('UI assertion timed out');
 };
 const check=(value,label)=>{if(!value)throw Error(label);};
 try{
   await wait(()=>el('state').textContent==='Stopped'&&el('saved-port').value);
   check(!el('setup').hidden&&el('start').disabled,'Initial setup state');
   check(typeof desktopAPI._store==='undefined'&&typeof desktopAPI.status==='function','Bridge scope');
   check(!window.pywebview||!window.pywebview.api||typeof window.pywebview.api.start==='undefined','No privileged JS bridge');
   check(!!document.querySelector('link[rel=stylesheet]').sheet,'Bundled CSS');
   const go=name=>document.querySelector('nav [data-view-target="'+name+'"]').click();
   const visible=name=>!document.querySelector('[data-view="'+name+'"]').hidden;
   const pages=['overview','settings','storage','accounts','domain','ssh','backup'];
   const checkView=name=>{
     check(pages.every(p=>visible(p)===(p===name)),'Exactly one view: '+name);
     check(document.querySelectorAll('nav [aria-current="page"]').length===1,'Single active navigation item');
     check(document.querySelector('nav [aria-current="page"]').dataset.viewTarget===name,'Active navigation: '+name);
     check(document.querySelector('[data-view="'+name+'"]').getClientRects().length>0,'Visible view: '+name);
   };
   checkView('overview');
   check(!el('owner-prompt').hidden,'Owner prompt');
   for(const page of pages){go(page);checkView(page);}
   go('domain');el('public-approval').checked=true;el('reconnect').checked=true;
   go('overview');go('domain');
   check(!el('public-approval').checked&&!el('reconnect').checked,'Navigation resets public approval');
   check(el('local-only').disabled,'Local fallback disabled when already stopped');
   // Render synthetic status only; never launch a cloud process.
   for(const [failure,expected] of Object.entries({origin_unavailable:'Local origin unavailable',process_exited:'Tunnel process exited',reconnect_failed:'Tunnel reconnect failed'})){
     show({running:false,owner:true,address:'Awaiting tunnel URL',mode:'named',
       tunnel:{failure,process_running:false,retrying:false,public_url:null,retries_used:3}});
     check(el('domain-status').textContent.startsWith(expected),'Sanitized failure: '+failure);
     check(!el('local-only').disabled&&el('start').disabled&&el('open').disabled,'Safe fallback controls');
     check(el('address').textContent==='Public URL unavailable','No stale public URL');
   }
   el('public-approval').checked=true;el('reconnect').checked=true;el('local-only').click();
   await wait(()=>el('local-only').disabled&&el('domain-status').textContent==='Local mode');
   check(!el('public-approval').checked&&!el('reconnect').checked,'Fallback clears approval');

   go('settings');
   el('saved-port').value='8088';el('saved-theme').value='dark';el('saved-quota').value='32';
   document.querySelector('#settings-form button').click();
   await wait(()=>document.documentElement.classList.contains('dark')&&el('message').textContent==='Settings saved.');
   await wait(()=>el('scan-status').textContent.includes('Disabled'));
   go('accounts');checkView('accounts');
   el('begin').click();
   await wait(()=>el('key').textContent.length>=16);
   el('name').value='testowner';el('password').value='disposable GUI test password';el('owner-confirm').value=el('password').value;
   el('code').value=await callDesktop('gui_totp',el('key').textContent);
   document.querySelector('#create button').click();
   await wait(()=>el('setup').hidden&&!el('start').disabled);
   go('overview');checkView('overview');check(el('owner-prompt').hidden,'Owner prompt dismissed');
   el('port').value=String(TEST_PORT);el('start').click();
   await wait(()=>el('state').textContent==='Running');
   await callDesktop('gui_report','running');
   await wait(()=>callDesktop('gui_continue'));
   el('stop').click();
   await wait(()=>el('state').textContent==='Stopped');
   await callDesktop('gui_report','stopped');
 }catch(e){await callDesktop('gui_report','failed: '+e.message);}
})()
"""

def run_gui_check():
    import webview
    import pyotp
    from manager import Manager,ROOT,start_desktop_webview
    from desktop_origin import DesktopOrigin
    with tempfile.TemporaryDirectory() as tmp:
        m=Manager(Path(tmp)/'private',exclusive=True)
        reports=Queue(); resume=threading.Event()
        with socket.socket() as s:
            s.bind(('127.0.0.1',0))
            port=s.getsockname()[1]
        def report(message):
            reports.put(str(message)[:200])
            return True
        origin=DesktopOrigin(m,ROOT/'desktop',GUI_JS.replace('TEST_PORT',str(port)),{
            'gui_totp':lambda key:pyotp.TOTP(key).now(),
            'gui_report':report,'gui_continue':resume.is_set})
        w=webview.create_window('Personal Server GUI test',origin.url,width=900,height=680)
        m._window=w
        outcome=[]
        def verify():
            try:
                stage=reports.get(timeout=70)
                if stage!='running': raise RuntimeError(stage)
                assert m.settings()=={'port':8088,'theme':'dark','quota_mib':32}
                with urlopen(f'http://127.0.0.1:{port}/health',timeout=5) as response:  # nosec B310
                    assert json.load(response)=={'mode':'local','status':'ok'}
                resume.set()
                stage=reports.get(timeout=25)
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
            origin.close()
            m.stop()
            m._lease.release()
        if outcome!=[True]: raise RuntimeError('Native GUI smoke test failed: '+str(outcome))
        print('Native WebView GUI smoke test passed (local-only).')
