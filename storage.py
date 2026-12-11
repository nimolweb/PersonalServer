"""Owner-scoped resumable upload reservations and chunks."""
import hashlib
import os
import re
import secrets
import time
from pathlib import Path
from malware import enforce as enforce_scan
from privatefs import windows_private

CHUNK=1024*1024
FILE_LIMIT=64*CHUNK
EXPIRY=24*3600

def clean_name(value):
    if not isinstance(value,str): raise ValueError('Invalid filename')
    name=Path(value.replace('\\','/')).name[:180]
    if not name or any(ord(c)<32 or ord(c)==127 for c in name): raise ValueError('Invalid filename')
    return name

def prune(db):
    db.execute('DELETE FROM uploads WHERE touched<?',(int(time.time())-EXPIRY,))

def used_bytes(store,db):
    disk=0
    for path in store.files.iterdir():
        try:
            if not path.is_symlink() and path.is_file(): disk+=path.stat().st_size
        except FileNotFoundError: pass
    return disk+db.execute('SELECT COALESCE(SUM(size),0) FROM uploads').fetchone()[0]

def register_uploads(app,store,need,valid_file,allowed,quota,require_scan=False):
    from flask import abort,g,jsonify,request

    def owned(db,uid):
        if not re.fullmatch(r'[0-9a-f]{48}',uid): abort(404)
        row=db.execute('SELECT * FROM uploads WHERE id=? AND owner=? AND touched>=?',(uid,g.user['id'],int(time.time())-EXPIRY)).fetchone()
        if not row: abort(404)
        return row

    @app.get('/api/uploads')
    @need('upload')
    def pending_uploads():
        return jsonify([dict(r) for r in store.all('SELECT id,name,size,fingerprint,received FROM uploads WHERE owner=? AND touched>=?',(g.user['id'],int(time.time())-EXPIRY))])

    @app.post('/api/uploads')
    @need('upload')
    def begin_upload():
        data=request.get_json(silent=True)
        if not isinstance(data,dict): abort(400)
        try: name=clean_name(data.get('name'))
        except ValueError: abort(400)
        size,fp=data.get('size'),data.get('fingerprint')
        if type(size) is not int or not 1<=size<=FILE_LIMIT: abort(413)
        if not isinstance(fp,str) or not re.fullmatch(r'[0-9a-f]{64}',fp): abort(400)
        if Path(name).suffix.lower() not in allowed: abort(415)
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            prune(db)
            existing=db.execute('SELECT id,received FROM uploads WHERE owner=? AND name=? AND size=? AND fingerprint=?',(g.user['id'],name,size,fp)).fetchone()
            if existing: return jsonify(id=existing['id'],received=existing['received'])
            if used_bytes(store,db)+size>quota: abort(413)
            if db.execute('SELECT COUNT(*) FROM uploads WHERE owner=?',(g.user['id'],)).fetchone()[0]>=8: abort(429)
            uid=secrets.token_hex(24)
            db.execute('INSERT INTO uploads(id,owner,name,size,fingerprint,touched) VALUES(?,?,?,?,?,?)',(uid,g.user['id'],name,size,fp,int(time.time())))
        return jsonify(id=uid,received=0),201

    @app.put('/api/uploads/<uid>/<int:offset>')
    @need('upload')
    def put_chunk(uid,offset):
        request.max_content_length=CHUNK
        if request.mimetype!='application/octet-stream': abort(415)
        if request.content_length is None or not 1<=request.content_length<=CHUNK: abort(413)
        data=request.get_data(cache=False)
        if len(data)!=request.content_length: abort(400)
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row=owned(db,uid)
            if offset<row['received']:
                old=db.execute('SELECT content FROM upload_chunks WHERE upload_id=? AND offset=?',(uid,offset)).fetchone()
                if not old or old['content']!=data: abort(409)
                return jsonify(received=row['received'])
            if offset!=row['received'] or len(data)!=min(CHUNK,row['size']-offset): abort(409)
            db.execute('INSERT INTO upload_chunks VALUES(?,?,?)',(uid,offset,data))
            received=offset+len(data)
            db.execute('UPDATE uploads SET received=?,touched=? WHERE id=?',(received,int(time.time()),uid))
        return jsonify(received=received)

    @app.post('/api/uploads/<uid>/finish')
    @need('upload')
    def finish_upload(uid):
        if not re.fullmatch(r'[0-9a-f]{48}',uid): abort(404)
        target=store.files/uid
        created=False
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            existing=db.execute('SELECT id,name,size FROM files WHERE id=? AND owner=?',(uid,g.user['id'])).fetchone()
            if existing: return jsonify(success=True,url='/uploads/files/'+uid,filename=existing['name'],size=existing['size'])
            row=owned(db,uid)
            if row['received']!=row['size']: abort(409)
            first=db.execute('SELECT content FROM upload_chunks WHERE upload_id=? AND offset=0',(uid,)).fetchone()
            if not first or not valid_file(Path(row['name']).suffix.lower(),first['content'],row['size']): abort(415)
            try:
                offset=0; digest=hashlib.sha256()
                with target.open('xb') as output:
                    created=True
                    for chunk in db.execute('SELECT offset,content FROM upload_chunks WHERE upload_id=? ORDER BY offset',(uid,)):
                        if chunk['offset']!=offset: abort(409)
                        output.write(chunk['content']); digest.update(chunk['content']); offset+=len(chunk['content'])
                if offset!=row['size'] or digest.hexdigest()!=row['fingerprint']: abort(422)
                if os.name!='nt': target.chmod(0o600)
                windows_private(target)
                enforce_scan(target,require_scan)
                db.execute('INSERT INTO files VALUES(?,?,?,?)',(uid,g.user['id'],row['name'],row['size']))
                db.execute('DELETE FROM uploads WHERE id=?',(uid,))
                db.execute('INSERT INTO audit(created,actor,event) VALUES(?,?,?)',(int(time.time()),g.user['id'],'Resumable file completed'))
                db.commit()
            except BaseException:
                if created: target.unlink(missing_ok=True)
                raise
        return jsonify(success=True,url='/uploads/files/'+uid,filename=row['name'],size=row['size'])

    @app.delete('/api/uploads/<uid>')
    @need('upload')
    def cancel_upload(uid):
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            owned(db,uid)
            db.execute('DELETE FROM uploads WHERE id=?',(uid,))
        return jsonify(success=True)
