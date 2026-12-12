"""Offline encrypted export and restore into a NEW data directory.

Stop all Personal Server processes before use. The OS account is trusted.
"""
import argparse
import base64
import getpass
import io
import os
import re
import sqlite3
import tempfile
import zipfile
from contextlib import closing
from pathlib import Path
from cryptography.fernet import Fernet
from privatefs import windows_private
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b'PSBACKUP1\n'
LIMIT = 300 * 1024 * 1024

def cipher(password, salt):
    if not isinstance(password, str) or not 14 <= len(password) <= 256:
        raise ValueError('Backup password must be 14–256 characters')
    key = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode())
    return Fernet(base64.urlsafe_b64encode(key))

def inventory(db_path):
    with closing(sqlite3.connect(db_path.resolve().as_uri()+'?mode=ro', uri=True)) as db:
        if db.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
            raise ValueError('Database integrity check failed')
        if db.execute('PRAGMA user_version').fetchone()[0] not in (1,2,3,4,5):
            raise ValueError('Unsupported schema')
        if db.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('Invalid database relationships')
        rows = db.execute('SELECT id,size FROM files').fetchall()
    if any(not re.fullmatch('[0-9a-f]{48}', i) or not 0 <= s <= 64*1024*1024 for i,s in rows):
        raise ValueError('Invalid file inventory')
    return dict(rows)

def export_backup(root, output, password):
    root, output = Path(root), Path(output)
    source = root/'server.sqlite3'
    if source.is_symlink() or not source.is_file() or (root/'files').is_symlink():
        raise ValueError('Invalid data directory')
    salt = os.urandom(16)
    encryption = cipher(password,salt)
    with tempfile.TemporaryDirectory() as tmp:
        windows_private(Path(tmp),True)
        snapshot = Path(tmp)/'server.sqlite3'
        with closing(sqlite3.connect(source.resolve().as_uri()+'?mode=ro',uri=True)) as db, closing(sqlite3.connect(snapshot)) as dest:
            db.backup(dest)
            dest.execute('PRAGMA foreign_keys=ON')
            with dest:
                dest.execute('DELETE FROM sessions')
                if dest.execute('PRAGMA user_version').fetchone()[0]>=3:
                    dest.execute('DELETE FROM uploads')
                if dest.execute('PRAGMA user_version').fetchone()[0]>=5:
                    dest.execute('DELETE FROM recovery_codes')
                    dest.execute('DELETE FROM invitations')
            dest.execute('VACUUM')
        files = inventory(snapshot)
        if sum(files.values())+snapshot.stat().st_size > LIMIT:
            raise ValueError('Backup exceeds development size limit')
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,'w',compression=zipfile.ZIP_STORED) as z:
            z.write(snapshot,'server.sqlite3')
            for ident,size in files.items():
                p=root/'files'/ident
                if p.is_symlink() or not p.is_file() or p.stat().st_size!=size:
                    raise ValueError('File inventory mismatch; stop the server and retry')
                z.write(p,'files/'+ident)
        blob=MAGIC+salt+encryption.encrypt(stream.getvalue())
        if len(blob)>LIMIT*2: raise ValueError('Backup too large')
        # Exclusive create: never overwrite a previous backup.
        fd=os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        try:
            with os.fdopen(fd,'wb') as f:
                windows_private(output,True)
                f.write(blob)
        except BaseException:
            output.unlink(missing_ok=True)
            raise

def restore_backup(source, destination, password):
    source,destination=Path(source),Path(destination)
    if destination.exists() or destination.is_symlink(): raise ValueError('Restore requires a new directory')
    if source.stat().st_size>LIMIT*2: raise ValueError('Backup too large')
    blob=source.read_bytes()
    if not blob.startswith(MAGIC): raise ValueError('Unsupported backup')
    start=len(MAGIC)
    plain=cipher(password,blob[start:start+16]).decrypt(blob[start+16:])
    with zipfile.ZipFile(io.BytesIO(plain)) as z:
        entries=z.infolist(); names=[i.filename for i in entries]
        if len(set(names))!=len(names) or 'server.sqlite3' not in names or sum(i.file_size for i in entries)>LIMIT:
            raise ValueError('Invalid backup inventory')
        if any(n!='server.sqlite3' and not re.fullmatch(r'files/[0-9a-f]{48}',n) for n in names):
            raise ValueError('Invalid backup paths')
        # Validate in staging before creating the destination. Never extract archive paths blindly.
        with tempfile.TemporaryDirectory(dir=destination.parent) as stage:
            stage=Path(stage); windows_private(stage,True)
            (stage/'files').mkdir(mode=0o777 if os.name=='nt' else 0o700)
            windows_private(stage/'files',True)
            for n in names:
                fd=os.open(stage/n,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,'wb') as f, z.open(n) as src:
                    windows_private(stage/n)
                    import shutil
                    shutil.copyfileobj(src,f)
            db=stage/'server.sqlite3'; expected=inventory(db)
            if set(names)!={'server.sqlite3',*('files/'+i for i in expected)} or any((stage/'files'/i).stat().st_size!=s for i,s in expected.items()):
                raise ValueError('File inventory mismatch')
            with closing(sqlite3.connect(db)) as conn:
                with conn:
                    conn.execute('DELETE FROM sessions')
                    if conn.execute('PRAGMA user_version').fetchone()[0]>=5:
                        conn.execute('DELETE FROM recovery_codes')
                        conn.execute('DELETE FROM invitations')
                conn.execute('VACUUM')
            destination.mkdir(mode=0o700)
            windows_private(destination,True)
            os.replace(stage/'files',destination/'files')
            os.replace(db,destination/'server.sqlite3')

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('action',choices=['export','restore']); p.add_argument('source'); p.add_argument('destination'); a=p.parse_args()
    password=getpass.getpass('Backup password: ')
    if a.action=='export':
        if password!=getpass.getpass('Confirm password: '): p.error('Passwords do not match')
        from localstate import DataLease
        with DataLease(a.source): export_backup(a.source,a.destination,password)
    else: restore_backup(a.source,a.destination,password)
    print('Completed.')

if __name__=='__main__': main()
