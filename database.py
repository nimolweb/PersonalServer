"""Private SQLite data and transactional operations."""
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from localstate import data_root
from privatefs import protect_root, windows_private

ROLES = ('Owner', 'Administrator', 'Moderator', 'Member', 'Viewer')

class Database:
    def __init__(self, root=None):
        self.root = data_root(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        protect_root(self.root)
        self.files = self.root / 'files'
        if self.files.is_symlink(): raise ValueError('Storage directory must not be a symbolic link')
        # Windows Python 3.12.4+ gives mode=0700 its own ACL, not inherited ACLs.
        self.files.mkdir(mode=0o777 if os.name=='nt' else 0o700, exist_ok=True)
        windows_private(self.files,True)
        self.path = self.root / 'server.sqlite3'
        if self.path.is_symlink(): raise ValueError('Database must not be a symbolic link')
        if os.name=='nt':
            if not self.path.exists(): self.path.touch(exist_ok=False)
            windows_private(self.path,True)
        with self.connect() as db:
            version = db.execute('PRAGMA user_version').fetchone()[0]
            if version not in (0,1,2,3,4,5): raise ValueError('Unsupported database schema version')
            db.executescript('''
                CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL COLLATE NOCASE,
                    password TEXT NOT NULL, role TEXT NOT NULL, mfa TEXT, last_step INTEGER NOT NULL DEFAULT -1,
                    active INTEGER NOT NULL DEFAULT 1);
                CREATE TABLE IF NOT EXISTS sessions(digest TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users(id), name TEXT NOT NULL, size INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, created INTEGER NOT NULL, actor INTEGER, event TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS attempts(key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS custom_roles(name TEXT PRIMARY KEY COLLATE NOCASE,
                    can_read INTEGER NOT NULL CHECK(can_read IN (0,1)),
                    can_upload INTEGER NOT NULL CHECK(can_upload IN (0,1)),
                    can_share INTEGER NOT NULL CHECK(can_share IN (0,1)));
                CREATE TABLE IF NOT EXISTS file_shares(file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
                    recipient INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    PRIMARY KEY(file_id,recipient));
                CREATE TABLE IF NOT EXISTS uploads(id TEXT PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    name TEXT NOT NULL, size INTEGER NOT NULL CHECK(size>0), fingerprint TEXT NOT NULL,
                    received INTEGER NOT NULL DEFAULT 0, touched INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS upload_chunks(upload_id TEXT NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
                    offset INTEGER NOT NULL, content BLOB NOT NULL, PRIMARY KEY(upload_id,offset));
                CREATE TABLE IF NOT EXISTS local_preferences(key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS recovery_codes(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    digest TEXT NOT NULL, PRIMARY KEY(user_id,digest));
                CREATE TABLE IF NOT EXISTS invitations(id TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL,
                    name TEXT NOT NULL COLLATE NOCASE, role TEXT NOT NULL, expires INTEGER NOT NULL);
                PRAGMA user_version=5;
            ''')
        if os.name=='nt':
            windows_private(self.files)
            windows_private(self.path)
        if os.name != 'nt':
            self.root.chmod(0o700)
            self.files.chmod(0o700)
            self.path.chmod(0o600)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        try:
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def one(self, sql, args=()):
        with self.connect() as db:
            return db.execute(sql, args).fetchone()

    def all(self, sql, args=()):
        with self.connect() as db:
            return db.execute(sql, args).fetchall()
