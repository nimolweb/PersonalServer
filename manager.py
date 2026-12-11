"""Private desktop manager. Local-only development build."""
from pathlib import Path
import sqlite3
import shutil
import socket
import secrets
import zipfile
import time
from localstate import DataLease, DataBusyError, preferences, save_preferences
from backup import export_backup, restore_backup
from cryptography.fernet import InvalidToken
from tunnel import Tunnel
import threading
import webbrowser
from database import Database
from security import provision, set_account_active, revoke_account, set_custom_role, replace_recovery_codes, create_invitation, list_invitations, revoke_invitation

ROOT=Path(__file__).resolve().parent
class Manager:
    def __init__(self, data_dir=None, exclusive=False):
        self._lease=DataLease(data_dir).acquire() if exclusive else None
        try: self._store=Database(self._lease.root if self._lease else data_dir) if self._lease or data_dir else Database()
        except BaseException:
            if self._lease: self._lease.release()
            raise
        self._server=None; self._thread=None; self._port=preferences(self._store)['port']; self._pending=None; self._pending_admin=None; self._lock=threading.RLock(); self._tunnel=Tunnel(); self._mode='local'; self._window=None
    def status(self):
        with self._lock:
            tunnel=self._tunnel.status()
            return {'running':bool(self._thread and self._thread.is_alive()),'owner':bool(self._store.one("SELECT 1 FROM users WHERE role='Owner' AND active=1")),'address':f'http://127.0.0.1:{self._port}' if self._mode=='local' else (tunnel['public_url'] or 'Awaiting tunnel URL'),'mode':self._mode,'tunnel':tunnel}
    def begin_setup(self):
        import pyotp
        with self._lock:
            if self.status()['owner']: return {'error':'Owner already exists'}
            self._pending=(pyotp.random_base32(),time.monotonic()+300); return {'key':self._pending[0]}
    def finish_setup(self,name,password,code,confirmation=None):
        with self._lock:
            if not self._pending or self._pending[1]<time.monotonic() or self.status()['owner']:
                self._pending=None; return {'error':'Generate a new setup key (valid for five minutes)'}
            if confirmation!=password: return {'error':'Passwords do not match'}
            try: provision(self._store,name,password,'Owner',self._pending[0],code)
            except (ValueError,TypeError): return {'error':'Check username, password and authenticator code.'}
            self._pending=None; return {'ok':True}
    def settings(self):
        with self._lock:
            return preferences(self._store)
    def save_settings(self,port,theme,quota_mib):
        with self._lock:
            if not self._offline(): return {'error':'Stop the server before changing settings'}
            try: result=save_preferences(self._store,port,theme,quota_mib)
            except (ValueError,TypeError,sqlite3.Error): return {'error':'Invalid settings or quota below current usage'}
            self._port=result['port']
            return {'ok':True,'settings':result}
    def begin_admin(self):
        import pyotp
        with self._lock:
            if not self.status()['owner']: return {'error':'Create Owner first'}
            self._pending_admin=(pyotp.random_base32(),time.monotonic()+300)
            return {'key':self._pending_admin[0]}
    def finish_admin(self,name,password,confirmation,code):
        with self._lock:
            if not self.status()['owner'] or not self._pending_admin or self._pending_admin[1]<time.monotonic():
                self._pending_admin=None; return {'error':'Generate a new Administrator key'}
            if password!=confirmation: return {'error':'Passwords do not match'}
            try: provision(self._store,name,password,'Administrator',self._pending_admin[0],code)
            except (ValueError,TypeError,sqlite3.IntegrityError): return {'error':'Check account details and authenticator code'}
            self._pending_admin=None
            return {'ok':True}
    def start(self,port):
        return self._start_http(port)
    def _start_http(self,port,access_gate=None,quick_origin=None,tunnel_active=None):
        from waitress import create_server
        from runserver import create_app
        with self._lock:
            if not self.status()['owner']: return {'error':'Create Owner first'}
            if self.status()['running'] or self._tunnel.status()['process_running'] or self._tunnel.status()['retrying']: return {'error':'Stop the previous server or tunnel first'}
            if type(port) is not int or not 1024<=port<=65535: return {'error':'Invalid port'}
            try:
                self._server=create_server(create_app(self._store,port,access_gate=access_gate,quick_origin=quick_origin,tunnel_active=tunnel_active),host='127.0.0.1',port=port,clear_untrusted_proxy_headers=False)
                self._port=port; self._thread=threading.Thread(target=self._server.run,daemon=True); self._thread.start()
            except OSError: return {'error':'Could not bind local port'}
            return self.status()
    def start_tunnel(self,mode,port,domain,team,audience,approved,reconnect=False):
        from connectivity import AccessConfig, AccessGate
        with self._lock:
            if approved is not True or type(reconnect) is not bool or mode not in ('quick','named'):
                return {'error':'Explicit approval and valid mode required'}
            if not self._offline():
                return {'error':'Stop the previous server or tunnel before changing modes'}
            try:
                config=AccessConfig(domain,team,audience,port) if mode=='named' else None
                gate=AccessGate(config) if config else None
                self._mode=mode
                result=self._start_http(port,access_gate=gate,quick_origin=self._tunnel.quick_host if mode=='quick' else None,tunnel_active=self._tunnel.active if gate else None)
                if result.get('error'):
                    self._mode='local'; return result
                # The local listener must be reachable before cloudflared starts.
                with socket.create_connection(('127.0.0.1',port),timeout=3): pass
                self._tunnel.start(mode,port,approved,config,self._store.root/'cloudflare.token' if config else None,
                                   retries=3 if reconnect else 0,origin_alive=lambda:bool(self._thread and self._thread.is_alive()))
                return self.status()
            except (ValueError,OSError):
                self.stop()
                return {'error':'Tunnel startup failed. Check official cloudflared installation, port and private token file.'}
    def ssh_status(self):
        return {'ssh_client_present':bool(shutil.which('ssh')), 'sftp_client_present':bool(shutil.which('sftp')),
                'cloudflared_present':bool(shutil.which('cloudflared')), 'server_configured_by_app':False}
    def ssh_guide(self,host,user,port):
        from connectivity import hostname
        import re
        try:
            host=hostname(host)
            if not isinstance(user,str) or user.lower()=='root' or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]{0,39}',user) or type(port) is not int or not 1<=port<=65535:
                raise ValueError('Invalid account or port')
        except ValueError:
            return {'error':'Enter a valid SSH hostname, OS username and port'}
        return {'route':f'ssh://127.0.0.1:{port}', 'config':f'Host {host}\n    ProxyCommand cloudflared access ssh --hostname %h\n    StrictHostKeyChecking yes',
                'ssh':f'ssh {user}@{host}', 'sftp':f'sftp {user}@{host}', 'verified':False}
    def _offline(self):
        return not self.status()['running'] and not self._tunnel.status()['process_running'] and not self._tunnel.status()['retrying']
    def backup_data(self,password,confirmation):
        with self._lock:
            if not self._offline() or not self.status()['owner'] or not self._window:
                return {'error':'Stop every server process and configure the Owner first'}
            if not isinstance(password,str) or not 14<=len(password)<=256 or password!=confirmation:
                return {'error':'Backup passwords must match and be 14–256 characters'}
            import webview
            selected=self._window.create_file_dialog(webview.FileDialog.SAVE,save_filename='PersonalServer.psb',file_types=('Encrypted backup (*.psb)',))
            if not selected: return {'cancelled':True}
            output=Path(selected if isinstance(selected,str) else selected[0])
            if output.suffix.lower()!='.psb' or output.resolve().is_relative_to(self._store.root):
                return {'error':'Choose a .psb file outside the active private data directory'}
            try: export_backup(self._store.root,output,password)
            except (OSError,ValueError,sqlite3.Error): return {'error':'Backup failed; check disk space, permissions and file inventory'}
            return {'ok':True,'message':'Encrypted backup saved'}
    def restore_data(self,password,approved):
        with self._lock:
            if not self._offline() or approved is not True or not self._window:
                return {'error':'Stop every server process and approve restoring into a new directory'}
            if not isinstance(password,str) or not 14<=len(password)<=256:
                return {'error':'Invalid backup password'}
            import webview
            selected=self._window.create_file_dialog(webview.FileDialog.OPEN,allow_multiple=False,file_types=('Encrypted backup (*.psb)',))
            if not selected: return {'cancelled':True}
            source=Path(selected if isinstance(selected,str) else selected[0])
            parents=self._window.create_file_dialog(webview.FileDialog.FOLDER)
            if not parents: return {'cancelled':True}
            parent=Path(parents if isinstance(parents,str) else parents[0]).resolve()
            if parent.is_relative_to(self._store.root):
                return {'error':'Select a directory outside current server data'}
            destination=parent/('PersonalServer-restored-'+secrets.token_hex(6))
            try:
                restore_backup(source,destination,password)
                restored=Database(destination)
                if not restored.one("SELECT 1 FROM users WHERE role='Owner' AND active=1"):
                    return {'error':'Restored directory has no active Owner; current data unchanged'}
                if self._lease:
                    new_lease=DataLease(destination).acquire()
                    self._lease.release(); self._lease=new_lease
                self._store=restored
                self._port=preferences(restored)['port']
                self._pending=None; self._pending_admin=None
            except (OSError,ValueError,InvalidToken,sqlite3.Error,zipfile.BadZipFile,DataBusyError):
                return {'error':'Restore failed; check password, archive and available space'}
            return {'ok':True,'message':'Restored into '+str(destination)+'. Original data kept. To reopen later, use --data-dir with this path.'}
    def stop(self):
        with self._lock:
            try: self._tunnel.stop()
            except (OSError,TimeoutError): return {'error':'Tunnel shutdown incomplete; retry Stop'}
            if self._server:
                self._server.close(); self._server.task_dispatcher.shutdown(); self._thread.join(timeout=3)
                if self._thread.is_alive(): return {'error':'Shutdown still pending'}
                self._server=None
            self._mode='local'
            return self.status()
    def users(self):
        with self._lock:
            return [dict(row) for row in self._store.all('SELECT name,role,active FROM users ORDER BY name')]
    def create_member(self,name,password,role):
        """Trusted local operator only; privileged enrollment stays on the MFA path."""
        with self._lock:
            if not self.status()['owner'] or (role not in ('Moderator','Member','Viewer') and (not isinstance(role,str) or not self._store.one('SELECT 1 FROM custom_roles WHERE name=?',(role,)))):
                return {'error':'Unsupported role or Owner not configured'}
            try: provision(self._store,name,password,role)
            except (ValueError,TypeError,sqlite3.IntegrityError):
                return {'error':'Check username, password and account availability'}
            return {'ok':True}
    def recovery_codes(self,name,password,code):
        with self._lock:
            try: return {'ok':True,'codes':replace_recovery_codes(self._store,name,password,code)}
            except (ValueError,TypeError): return {'error':'Verify the account password and a fresh authenticator code'}
    def invite(self,name,role,hours):
        with self._lock:
            try: return {'ok':True,**create_invitation(self._store,name,role,hours)}
            except (ValueError,TypeError,sqlite3.Error): return {'error':'Invitation unavailable; check username, role and expiry'}
    def invitations(self):
        with self._lock: return list_invitations(self._store)
    def cancel_invite(self,ident):
        with self._lock:
            try: revoke_invitation(self._store,ident); return {'ok':True}
            except ValueError: return {'error':'Invalid invitation'}
    def roles(self):
        return [dict(row) for row in self._store.all('SELECT * FROM custom_roles ORDER BY name')]
    def save_role(self,name,read,upload,share):
        try: return {'ok':True,'role':set_custom_role(self._store,name,read,upload,share)}
        except (ValueError,TypeError): return {'error':'Invalid role or permissions'}
    def scanner_status(self):
        from malware import status
        return status(self._store)
    def scanner_setting(self,enabled):
        from malware import set_required
        with self._lock:
            if not self._offline() or not self.status()['owner']: return {'error':'Stop the server and configure Owner first'}
            try: return {'ok':True,**set_required(self._store,enabled)}
            except (ValueError,OSError): return {'error':'Install official ClamAV and update signatures before enabling required scanning'}
    def storage(self):
        from storage import used_bytes
        with self._store.connect() as db:
            used=used_bytes(self._store,db)
        return {'used':used,'free':shutil.disk_usage(self._store.root).free,'path':str(self._store.root),'quota_mib':preferences(self._store)['quota_mib']}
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
        state=self.status()
        if state['running'] and (self._mode=='local' or state['tunnel']['public_url']): webbrowser.open(state['address'])
        return self.status()

def start_desktop_webview(worker=None):
    """Use pywebview's dedicated loopback asset server, not a file:// page."""
    import webview
    webview.settings['ALLOW_DOWNLOADS']=False
    webview.settings['ALLOW_FILE_URLS']=False
    webview.settings['OPEN_EXTERNAL_LINKS_IN_BROWSER']=True
    if 'ALLOWED_ORIGINS' in webview.settings: webview.settings['ALLOWED_ORIGINS']=[]
    # The HTTP server is private to the desktop asset directory. It is not the
    # Flask/Waitress application listener, and is never routed through cloudflared.
    webview.start(worker,debug=False,http_server=True,private_mode=True)

def main():
    import argparse
    import webview
    parser=argparse.ArgumentParser(description='Personal Server desktop')
    parser.add_argument('--data-dir')
    try: manager=Manager(parser.parse_args().data_dir,exclusive=True)
    except (DataBusyError,ValueError,OSError):
        # No privileged bridge is attached to the error window.
        webview.create_window('Personal Server — Already open',html='<h2>Cannot open the private data directory.</h2><p>Close other instances and choose a dedicated local data directory with supported filesystem permissions.</p>',width=480,height=200)
        webview.start(debug=False); return
    try:
        # Use fixed, bundled HTML as the only privileged page; no external hyperlinks.
        window=webview.create_window('Personal Server — Development',str(ROOT/'desktop'/'index.html'),js_api=manager,width=850,height=600,min_size=(600,450))
        manager._window=window
        window.events.closed += lambda: manager.stop()
        start_desktop_webview()
    finally:
        manager.stop()
        if manager._lease: manager._lease.release()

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
    elif sys.argv[1:]==['--gui-test']:
        from gui_check import run_gui_check
        run_gui_check()
    else: main()
