"""Separate, capability-protected desktop control origin.

Never expose this listener through cloudflared. The local OS account is trusted.
No pywebview js_api object is exposed; the bundled UI uses a narrow JSON API.
"""
import secrets
import threading
from pathlib import Path

METHODS = ["status","begin_setup","finish_setup","settings","save_settings","begin_admin","finish_admin","start","start_tunnel","ssh_status","ssh_guide","backup_data","restore_data","stop","users","create_member","recovery_codes","invite","invitations","cancel_invite","roles","save_role","scanner_status","scanner_setting","storage","account_action","domain_preview","open_site"]

BODY_LIMIT=65536
PROXY_HEADERS={'forwarded','via','x-real-ip','x-original-url','x-rewrite-url','true-client-ip'}

CSP = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

def create_desktop_app(manager, assets, token, test_script=None, test_methods=None):
    from flask import Flask, abort, jsonify, request, send_from_directory, Response
    app=Flask('personalserver-desktop',static_folder=None)
    app.config.update(MAX_CONTENT_LENGTH=BODY_LIMIT,DESKTOP_HOST=None)
    assets=Path(assets)
    methods={name:getattr(manager,name) for name in METHODS}
    # Internal test-only arguments; not available via HTTP or desktop UI.
    if test_script is not None: methods.update(test_methods or {})
    prefix='/'+token

    @app.before_request
    def protect():
        host=app.config['DESKTOP_HOST']
        if not host or request.remote_addr!='127.0.0.1' or request.host!=host: abort(403)
        # Do not trust proxy identity or a browser document from another origin,
        # including another service on localhost. Fetch Metadata is optional on
        # older WebViews; exact Origin and the capability remain mandatory for POST.
        if any(k.lower() in PROXY_HEADERS or k.lower().startswith(('x-forwarded-','cf-')) for k in request.headers.keys()):
            abort(403)
        if request.headers.get('Sec-Fetch-Site') not in (None,'none','same-origin'):
            abort(403)
        if request.headers.get('Origin') not in (None,'http://'+host):
            abort(403)
        if request.query_string or not request.path.startswith(prefix+'/'): abort(404)
        if request.method not in ('GET','HEAD'):
            if request.method!='POST' or request.headers.get('Origin')!='http://'+host or request.headers.get('X-PS-Desktop')!='1':
                abort(403)
            if request.mimetype!='application/json': abort(415)

    @app.after_request
    def headers(response):
        response.headers.update({'Cache-Control':'no-store','Referrer-Policy':'no-referrer',
            'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Content-Security-Policy':CSP,
            'Cross-Origin-Resource-Policy':'same-origin','Cross-Origin-Opener-Policy':'same-origin',
            'Permissions-Policy':'camera=(), microphone=(), geolocation=(), payment=()'})
        return response

    @app.errorhandler(Exception)
    def safe_error(exc):
        # Flask's default exception logging includes the secret capability path.
        # Return generic errors without logging paths or credential-bearing bodies.
        from werkzeug.exceptions import HTTPException
        if isinstance(exc,HTTPException): return jsonify(error='Local request rejected'),exc.code
        return jsonify(error='Local control operation failed'),500

    @app.get(prefix+'/index.html')
    def index():
        page=(assets/'index.html').read_text(encoding='utf-8')
        if test_script is not None:
            page=page.replace('</body>','<script src="gui-test.js"></script></body>')
        return Response(page,mimetype='text/html')

    @app.get(prefix+'/<name>')
    def asset(name):
        if name=='gui-test.js' and test_script is not None: return Response(test_script,mimetype='text/javascript')
        if name not in ('app.js','style.css'): abort(404)
        return send_from_directory(assets,name)

    @app.post(prefix+'/api/<name>')
    def invoke(name):
        fn=methods.get(name)
        if fn is None: abort(404)
        payload=request.get_json(silent=True)
        if not isinstance(payload,list) or len(payload)>8: abort(400)
        try:
            return jsonify(fn(*payload))
        except (ValueError,TypeError):
            return jsonify(error='Invalid local control request'),400
        except Exception:
            # No capability paths, secrets or raw exception details in responses.
            return jsonify(error='Local control operation failed'),500
    return app

class DesktopOrigin:
    def __init__(self,manager,assets,test_script=None,test_methods=None):
        from waitress import create_server
        token=secrets.token_urlsafe(32)
        self._app=create_desktop_app(manager,assets,token,test_script,test_methods)
        self._server=create_server(self._app,host='127.0.0.1',port=0,threads=4,
            max_request_body_size=BODY_LIMIT,max_request_header_size=16384,
            connection_limit=32,channel_timeout=60,clear_untrusted_proxy_headers=False)
        host='127.0.0.1:'+str(self._server.effective_port)
        self._app.config['DESKTOP_HOST']=host
        self.url='http://'+host+'/'+token+'/index.html'
        self._thread=threading.Thread(target=self._server.run,daemon=True)
        self._thread.start()

    def close(self):
        self._server.close()
        self._server.task_dispatcher.shutdown()
        self._thread.join(timeout=5)
