"""Private desktop manager. Local-only development build."""
from pathlib import Path
import sqlite3
import threading
import webbrowser
from database import Database
from security import provision, set_account_active, revoke_account

ROOT=Path(__file__).resolve().parent
class Manager:
    def __init__(self):
        self._store=Database(); self._server=None; self._thread=None; self._port=8000; self._pending=None; self._lock=threading.RLock()
    def status(self):
        with self._lock:
            return {'running':bool(self._thread and self._thread.is_alive()),'owner':bool(self._store.one("SELECT 1 FROM users WHERE role='Owner' AND active=1")),'address':f'http://127.0.0.1:{self._port}','mode':'Local Only'}
    def begin_setup(self):
        import pyotp
        with self._lock:
            if self.status()['owner']: return {'error':'Owner already exists'}
            self._pending=pyotp.random_base32(); return {'key':self._pending}
    def finish_setup(self,name,password,code):
        with self._lock:
            if not self._pending or self.status()['owner']: return {'error':'Setup not available'}
            try: provision(self._store,name,password,'Owner',self._pending,code)
            except (ValueError,TypeError): return {'error':'Check username, password and authenticator code.'}
            self._pending=None; return {'ok':True}
    def start(self,port):
        from waitress import create_server
        from runserver import create_app
        with self._lock:
            if not self.status()['owner']: return {'error':'Create Owner first'}
            if self.status()['running']: return {'error':'Server already running'}
            if type(port) is not int or not 1024<=port<=65535: return {'error':'Invalid port'}
            try:
                self._server=create_server(create_app(self._store,port),host='127.0.0.1',port=port,clear_untrusted_proxy_headers=False)
                self._port=port; self._thread=threading.Thread(target=self._server.run,daemon=True); self._thread.start()
            except OSError: return {'error':'Could not bind local port'}
            return self.status()
    def stop(self):
        with self._lock:
            if self._server:
                self._server.close(); self._server.task_dispatcher.shutdown(); self._thread.join(timeout=3)
                if self._thread.is_alive(): return {'error':'Shutdown still pending'}
                self._server=None
            return self.status()
    def users(self):
        with self._lock:
            return [dict(row) for row in self._store.all('SELECT name,role,active FROM users ORDER BY name')]
    def create_member(self,name,password,role):
        """Trusted local operator only; privileged enrollment stays on the MFA path."""
        with self._lock:
            if not self.status()['owner'] or role not in ('Moderator','Member','Viewer'):
                return {'error':'Unsupported role or Owner not configured'}
            try: provision(self._store,name,password,role)
            except (ValueError,TypeError,sqlite3.IntegrityError):
                return {'error':'Check username, password and account availability'}
            return {'ok':True}
    def account_action(self,name,action):
        with self._lock:
            if not self.status()['owner'] or not isinstance(name,str) or not 3<=len(name)<=40:
                return {'error':'Invalid account request'}
            try:
                if action=='revoke': revoke_account(self._store,name)
                elif action in ('suspend','enable'): set_account_active(self._store,name,action=='enable')
                else: return {'error':'Unknown action'}
            except ValueError as exc: return {'error':str(exc)}
            return {'ok':True}
    def domain_preview(self,domain,team,audience,port):
        from connectivity import AccessConfig
        try: return AccessConfig(domain,team,audience,port).preview()
        except ValueError as exc: return {'error':str(exc)}
    def open_site(self):
        if self.status()['running']: webbrowser.open(f'http://127.0.0.1:{self._port}')
        return self.status()

def main():
    import webview
    manager=Manager()
    # Use fixed, bundled HTML as the only privileged page; no external hyperlinks.
    window=webview.create_window('Personal Server — Development',str(ROOT/'desktop'/'index.html'),js_api=manager,width=850,height=600,min_size=(600,450))
    window.events.closed += lambda: manager.stop()
    webview.start(debug=False)

def self_test():
    """Frozen-binary smoke test: import runtime and check local HTTP application."""
    import tempfile
    import webview, waitress, pyotp, jwt
    from connectivity import AccessConfig
    from runserver import create_app
    with tempfile.TemporaryDirectory() as root:
        store=Database(root)
        client=create_app(store).test_client()
        assert client.get('/health',base_url='http://127.0.0.1:8000').status_code==200
        assert client.get('/api/files',base_url='http://127.0.0.1:8000').status_code==401
        assert (ROOT/'desktop'/'index.html').is_file()

if __name__=='__main__':
    import sys
    if sys.argv[1:]==['--self-test']: self_test()
    else: main()
