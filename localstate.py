"""Local-only data directory lease and validated preferences."""
import os
import stat
from pathlib import Path
from platformdirs import user_data_dir
from privatefs import plain_path

def data_root(root=None):
    path=Path(root or user_data_dir('PersonalServer',appauthor=False))
    if os.name=='nt' and (path.exists() or path.is_symlink()): plain_path(path)
    return path.resolve()

class DataBusyError(RuntimeError):
    pass

class DataLease:
    """OS-held advisory lock; never remove the lock file on release."""
    def __init__(self,root=None):
        self.root=data_root(root)
        self._file=None

    def acquire(self):
        if self._file is not None: return self
        self.root.mkdir(mode=0o700,parents=True,exist_ok=True)
        path=self.root/'instance.lock'
        if path.is_symlink(): raise ValueError('Invalid lock path')
        fd=os.open(path,os.O_RDWR|os.O_CREAT|getattr(os,'O_NOFOLLOW',0),0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode): raise ValueError('Invalid lock file')
            if os.name!='nt': os.fchmod(fd,0o600)
            f=os.fdopen(fd,'r+b',buffering=0)
        except BaseException:
            os.close(fd); raise
        try:
            if os.name=='nt':
                import msvcrt
                f.seek(0); msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(f.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError as exc:
            f.close()
            raise DataBusyError('Personal Server is already using this data directory. Close the other instance first.') from exc
        self._file=f
        return self

    def release(self):
        f,self._file=self._file,None
        if f is not None: f.close()

    def __enter__(self): return self.acquire()
    def __exit__(self,*_): self.release()

DEFAULTS={'port':8000,'theme':'system','quota_mib':250}

def preferences(store):
    result=DEFAULTS.copy()
    for row in store.all('SELECT key,value FROM local_preferences'):
        key,value=row['key'],row['value']
        if key=='theme' and value in ('system','light','dark'): result[key]=value
        elif key in ('port','quota_mib'):
            try: n=int(value)
            except (ValueError,TypeError): continue
            if (key=='port' and 1024<=n<=65535) or (key=='quota_mib' and 16<=n<=250): result[key]=n
    return result

def save_preferences(store,port,theme,quota_mib):
    if type(port) is not int or not 1024<=port<=65535: raise ValueError('Port must be 1024–65535')
    if theme not in ('system','light','dark'): raise ValueError('Invalid theme')
    if type(quota_mib) is not int or not 16<=quota_mib<=250: raise ValueError('Quota must be 16–250 MiB')
    from storage import prune,used_bytes
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        prune(db)
        if used_bytes(store,db)>quota_mib*1024*1024: raise ValueError('Quota is smaller than current usage')
        db.executemany('INSERT INTO local_preferences(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
            [('port',str(port)),('theme',theme),('quota_mib',str(quota_mib))])
    return preferences(store)
