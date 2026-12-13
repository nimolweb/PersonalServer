"""Local-only development foundation. No public tunnel or forwarded identity."""
import argparse
import os
import re
import secrets
import time
import threading
from pathlib import Path
from functools import wraps
from database import Database, ROLES
from localstate import DataLease, DataBusyError, preferences
from storage import register_uploads, clean_name, prune, used_bytes
from malware import required as scan_required, enforce as enforce_scan
from privatefs import plain_path, windows_private
from security import provision, login, identity, revoke, permits, can_read, digest, redeem_invitation

ROOT = Path(__file__).resolve().parent
MAX_BYTES = 10*1024*1024
HTTP_LIMITS=dict(max_request_body_size=MAX_BYTES+65536,max_request_header_size=32768,
                 connection_limit=64,clear_untrusted_proxy_headers=False)
# Conservative initial subset. Files are always served as attachments, never executed.
SIGNATURES = {'.png': (b'\x89PNG\r\n\x1a\n',), '.jpg': (b'\xff\xd8\xff',), '.jpeg': (b'\xff\xd8\xff',), '.pdf': (b'%PDF-',),
              '.gif': (b'GIF87a',b'GIF89a'), '.ogg': (b'OggS',), '.flac': (b'fLaC',),
              '.webm': (b'\x1a\x45\xdf\xa3',), '.zip': (b'PK\x03\x04',b'PK\x05\x06')}

ALLOWED_EXTENSIONS=set(SIGNATURES)|{'.webp','.wav','.mp4','.m4a','.mp3','.aac'}

def valid_file(ext, raw, total=None):
    if ext in SIGNATURES: return raw.startswith(SIGNATURES[ext])
    if ext in ('.webp','.wav'):
        return len(raw)>=12 and raw[:4]==b'RIFF' and raw[8:12]==(b'WEBP' if ext=='.webp' else b'WAVE')
    if ext in ('.mp4','.m4a'):
        return len(raw)>=16 and raw[4:8]==b'ftyp' and 16<=int.from_bytes(raw[:4],'big')<=(total if total is not None else len(raw))
    if ext=='.mp3':
        return raw.startswith(b'ID3') or (len(raw)>=4 and raw[0]==255 and raw[1]&0xe0==0xe0 and raw[1]&0x06!=0)
    if ext=='.aac':
        return len(raw)>=7 and raw[0]==255 and raw[1]&0xf6==0xf0
    return False

def create_app(store=None, port=8000, access_gate=None, quick_origin=None, tunnel_active=None):
    from flask import Flask, abort, g, jsonify, request, session, send_from_directory
    app = Flask(__name__, static_folder=None)
    store = store or Database()
    quota = preferences(store)['quota_mib']*1024*1024
    require_scan=scan_required(store)
    app.secret_key = secrets.token_bytes(32)
    if access_gate is not None:
        from connectivity import AccessGate
        if not isinstance(access_gate, AccessGate) or access_gate.config.port != port:
            raise ValueError('Invalid Access gate or origin port')
    if quick_origin is not None and (access_gate is not None or not callable(quick_origin)):
        raise ValueError('Invalid Quick Tunnel origin provider')
    local_hosts = (f'localhost:{port}', f'127.0.0.1:{port}')
    hosts = (access_gate.config.domain, access_gate.config.domain+':443') if access_gate else local_hosts
    origins = ('https://'+access_gate.config.domain,) if access_gate else tuple('http://'+h for h in local_hosts)
    app.config.update(MAX_CONTENT_LENGTH=MAX_BYTES+65536, SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE='Strict', SESSION_COOKIE_SECURE=bool(access_gate or quick_origin),
                      TRUSTED_HOSTS=[access_gate.config.domain] if access_gate else (None if quick_origin else ['localhost','127.0.0.1']))
    visitors = {}
    lock = threading.Lock()

    @app.before_request
    def guard():
        current_hosts, current_origins = hosts, origins
        if quick_origin is not None:
            domain = quick_origin()
            if not domain or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.trycloudflare\.com', domain):
                abort(403)
            current_hosts = (domain, domain+':443')
            current_origins = ('https://'+domain,)
        if request.remote_addr not in ('127.0.0.1','::1') or request.host not in current_hosts:
            abort(403)
        if access_gate:
            if tunnel_active is not None and not tunnel_active(): abort(403)
            import jwt
            try:
                claims = access_gate.verify(request.headers.get('CF-Access-Jwt-Assertion'))
            except jwt.InvalidTokenError:
                abort(403)
            edge = digest(claims['sub'])
            if session.get('edge') != edge:
                revoke(store, session.get('sid'))
                session.clear()
                session['edge'] = edge
        elif quick_origin is None and any(
                h.lower() in {'forwarded','via','x-real-ip','x-original-url','x-rewrite-url','true-client-ip'}
                or h.lower().startswith(('x-forwarded-','cf-'))
                for h in request.headers.keys()):
            abort(403)
        g.user = identity(store,session.get('sid'))
        if request.method not in ('GET','HEAD','OPTIONS'):
            if request.headers.get('Origin') not in current_origins:
                abort(403)
            csrf = session.get('csrf','')
            if not csrf or not secrets.compare_digest(csrf,request.headers.get('X-CSRF-Token','')):
                abort(403)

    @app.after_request
    def headers(resp):
        resp.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff', 'X-Frame-Options':'DENY',
            'Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"})
        return resp

    def need(permission=None):
        def decorator(fn):
            @wraps(fn)
            def inner(*a,**kw):
                if not g.user: abort(401)
                if permission and not permits(g.user['role'],permission,store): abort(403)
                return fn(*a,**kw)
            return inner
        return decorator

    @app.get('/health')
    def health(): return jsonify(status='ok',mode='access' if access_gate else ('quick' if quick_origin else 'local'))

    @app.get('/')
    @app.get('/upload.html')
    def index(): return send_from_directory(ROOT/'web','index.html')

    @app.get('/monitor.html')
    @need('audit')
    def monitor(): return send_from_directory(ROOT/'web','index.html')

    @app.get('/assets/<name>')
    def assets(name):
        if name not in ('style.css','app.js'): abort(404)
        return send_from_directory(ROOT/'web',name)

    @app.get('/api/session')
    def status():
        session.setdefault('csrf',secrets.token_urlsafe(32))
        return jsonify(csrf=session['csrf'],user=dict(g.user) if g.user else None,
                       upload=bool(g.user and permits(g.user['role'],'upload',store)),
                       read=bool(g.user and permits(g.user['role'],'read',store)),
                       audit=bool(g.user and permits(g.user['role'],'audit',store)),
                       share=bool(g.user and permits(g.user['role'],'share_own',store)))

    @app.post('/api/login')
    def sign_in():
        request.max_content_length=4096
        data=request.get_json(silent=True)
        if not isinstance(data,dict): abort(400)
        token=login(store,data.get('name'),data.get('password'),data.get('code'))
        if not token: return jsonify(error='Login unsuccessful'),401
        revoke(store,session.get('sid'))
        edge=session.get('edge')
        session.clear(); session['sid']=token; session['csrf']=secrets.token_urlsafe(32)
        if edge: session['edge']=edge
        return jsonify(success=True)

    @app.post('/api/invitations/redeem')
    def register_invited():
        if g.user: abort(409)
        request.max_content_length=4096
        data=request.get_json(silent=True)
        if not isinstance(data,dict) or not redeem_invitation(store,data.get('token'),data.get('password')):
            return jsonify(error='Invitation unsuccessful'),400
        return jsonify(success=True),201

    @app.post('/api/logout')
    def sign_out():
        revoke(store,session.get('sid')); session.clear()
        return jsonify(success=True)

    @app.get('/api/files')
    @need('read')
    def files():
        rows=store.all('SELECT id,owner,name,size FROM files') if permits(g.user['role'],'read_all',store) else store.all('SELECT id,owner,name,size FROM files WHERE owner=? OR id IN (SELECT file_id FROM file_shares WHERE recipient=?)',(g.user['id'],g.user['id']))
        return jsonify([dict(r,can_share=bool(r['owner']==g.user['id'] and permits(g.user['role'],'share_own',store)),can_delete=bool((r['owner']==g.user['id'] and permits(g.user['role'],'upload',store)) or permits(g.user['role'],'read_all',store))) for r in rows])

    @app.post('/api/files/<file_id>/share')
    @need('share_own')
    def share(file_id):
        if not re.fullmatch(r'[0-9a-f]{48}',file_id): abort(404)
        data=request.get_json(silent=True)
        if not isinstance(data,dict) or not isinstance(data.get('name'),str) or not re.fullmatch(r'[A-Za-z0-9_.-]{3,40}',data['name']) or type(data.get('allow')) is not bool:
            abort(400)
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if not db.execute('SELECT 1 FROM files WHERE id=? AND owner=?',(file_id,g.user['id'])).fetchone():
                abort(404)
            recipient=db.execute('SELECT id FROM users WHERE name=? AND active=1',(data['name'],)).fetchone()
            if not recipient or recipient['id']==g.user['id']: abort(404)
            if data['allow']:
                db.execute('INSERT OR IGNORE INTO file_shares VALUES(?,?)',(file_id,recipient['id']))
            else:
                db.execute('DELETE FROM file_shares WHERE file_id=? AND recipient=?',(file_id,recipient['id']))
            db.execute('INSERT INTO audit(created,actor,event) VALUES(?,?,?)',(int(time.time()),g.user['id'],'File share changed'))
        return jsonify(success=True)

    @app.post('/api/upload')
    @need('upload')
    def upload():
        f=request.files.get('file')
        if not f or not f.filename: abort(400)
        try: name=clean_name(f.filename)
        except ValueError: abort(400)
        ext=Path(name).suffix.lower()
        raw=f.stream.read(MAX_BYTES+1)
        if len(raw)>MAX_BYTES: abort(413)
        if not valid_file(ext,raw): abort(415)
        uid=secrets.token_hex(24); target=store.files/uid
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            prune(db)
            used=used_bytes(store,db)
            if used+len(raw)>quota: abort(413)
            created=False
            try:
                with target.open('xb') as output:
                    created=True
                    output.write(raw)
                if os.name!='nt': target.chmod(0o600)
                windows_private(target)
                enforce_scan(target,require_scan)
                db.execute('INSERT INTO files VALUES(?,?,?,?)',(uid,g.user['id'],name,len(raw)))
                db.commit()
            except BaseException:
                if created: target.unlink(missing_ok=True)
                raise
        return jsonify(success=True,filename=name,url='/uploads/files/'+uid,size=len(raw))

    @app.delete('/api/files/<file_id>')
    @need('read')
    def delete_file(file_id):
        if not re.fullmatch(r'[0-9a-f]{48}',file_id): abort(404)
        target=store.files/file_id
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            file=db.execute('SELECT * FROM files WHERE id=?',(file_id,)).fetchone()
            if not file: abort(404)
            if not ((file['owner']==g.user['id'] and permits(g.user['role'],'upload',store)) or permits(g.user['role'],'read_all',store)):
                abort(404)
            if target.is_symlink(): abort(409)
            # Remove metadata and cascading shares first. A failed unlink leaves
            # an inaccessible orphan, which is counted against disk/quota.
            db.execute('DELETE FROM files WHERE id=?',(file_id,))
            db.execute('INSERT INTO audit(created,actor,event) VALUES(?,?,?)',(int(time.time()),g.user['id'],'File access removed'))
        try: target.unlink(missing_ok=True)
        except OSError: return jsonify(success=False,error='Access removed; local cleanup required'),409
        return jsonify(success=True)

    @app.get('/uploads/files/<file_id>')
    @need('read')
    def download(file_id):
        if not re.fullmatch(r'[0-9a-f]{48}',file_id): abort(404)
        file=store.one('SELECT * FROM files WHERE id=?',(file_id,))
        if not file or not can_read(g.user,file,store): abort(404)
        try:
            plain_path(store.files/file_id)
            windows_private(store.files/file_id)
        except (OSError,ValueError): abort(404)
        return send_from_directory(store.files,file_id,as_attachment=True,download_name=file['name'],mimetype='application/octet-stream')

    register_uploads(app,store,need,valid_file,ALLOWED_EXTENSIONS,quota,require_scan)

    @app.post('/visitor')
    @app.post('/heartbeat')
    @app.post('/page')
    @need()
    def heartbeat():
        with lock:
            now=time.time()
            for uid in list(visitors):
                if now-visitors[uid]['last_seen']>300: del visitors[uid]
            visitors[g.user['id']]={'name':g.user['name'],'last_seen':now}
        return jsonify(status='ok')

    @app.get('/visitors')
    @need('audit')
    def visitor_list():
        with lock:
            return jsonify([dict(v,online=time.time()-v['last_seen']<=30) for v in visitors.values() if time.time()-v['last_seen']<=300])
    return app

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port',type=int)
    parser.add_argument('--data-dir')
    parser.add_argument('--create-user',choices=ROLES)
    commands=parser.add_mutually_exclusive_group()
    commands.add_argument('--suspend-user')
    commands.add_argument('--enable-user')
    commands.add_argument('--revoke-user')
    commands.add_argument('--list-users',action='store_true')
    commands.add_argument('--reset-user')
    args=parser.parse_args()
    try:
        with DataLease(args.data_dir) as lease:
            run_command(parser,args,Database(lease.root))
    except DataBusyError as exc: parser.error(str(exc))

def run_command(parser,args,store):
    if args.port is None: args.port=preferences(store)['port']
    from security import set_account_active, revoke_account, reset_account
    if args.suspend_user or args.enable_user:
        set_account_active(store,args.suspend_user or args.enable_user,bool(args.enable_user)); return
    if args.revoke_user:
        revoke_account(store,args.revoke_user); return
    if args.list_users:
        for row in store.all('SELECT name,role,active FROM users ORDER BY name'):
            print(row['name'],row['role'],'Active' if row['active'] else 'Suspended')
        return
    if args.reset_user:
        import getpass
        user=store.one('SELECT role,mfa FROM users WHERE name=?',(args.reset_user,))
        if not user: parser.error('Unknown account')
        password=getpass.getpass('New password: ')
        if password!=getpass.getpass('Confirm password: '): parser.error('Passwords do not match')
        mfa=code=None
        if user['role'] in ('Owner','Administrator') or user['mfa']:
            import pyotp
            mfa=pyotp.random_base32(); print('Enroll new authenticator key privately:',mfa)
            code=getpass.getpass('New authenticator code: ')
        reset_account(store,args.reset_user,password,mfa,code); print('Account recovered; sessions revoked'); return
    if args.create_user:
        import getpass
        name=input('Username: '); password=getpass.getpass('Password: ')
        mfa=code=None
        if args.create_user in ('Owner','Administrator'):
            import pyotp
            mfa=pyotp.random_base32(); print('Enter this key in your authenticator privately:',mfa)
            code=getpass.getpass('Authenticator code: ')
        provision(store,name,password,args.create_user,mfa,code); print('Account created'); return
    if not store.one("SELECT 1 FROM users WHERE role='Owner' AND active=1"):
        parser.error('Create the Owner locally before starting')
    if not 1024<=args.port<=65535: parser.error('Port must be 1024–65535')
    from waitress import serve
    serve(create_app(store,args.port),host='127.0.0.1',port=args.port,**HTTP_LIMITS)

if __name__=='__main__': main()
