"""Authentication and authorization shared by the CLI and Flask app."""
import hashlib
import re
import secrets
import time
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from database import ROLES

HASHER = PasswordHasher()
DUMMY = HASHER.hash(secrets.token_urlsafe(32))
PERMISSIONS = {
    'Owner': {'upload', 'read', 'read_all', 'audit'},
    'Administrator': {'upload', 'read', 'read_all', 'audit'},
    'Moderator': {'upload', 'read'},
    'Member': {'upload', 'read'},
    'Viewer': {'read'},
    'Guest': set(),
}

def permits(role, action):
    return action in PERMISSIONS.get(role, set())

def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()

def check_password(encoded, password):
    try:
        return HASHER.verify(encoded, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError, TypeError):
        return False

def check_totp(secret, code):
    import pyotp
    if not isinstance(code, str) or not re.fullmatch(r'[0-9]{6}', code):
        return None
    step = int(time.time()) // 30
    totp = pyotp.TOTP(secret)
    for candidate in (step, step - 1, step + 1):
        if secrets.compare_digest(totp.at(candidate * 30), code):
            return candidate
    return None

def provision(store, name, password, role='Owner', mfa=None, code=None):
    if not isinstance(name, str) or not isinstance(password, str) or role not in ROLES or not re.fullmatch(r'[A-Za-z0-9_.-]{3,40}', name):
        raise ValueError('Invalid name or role')
    if not 14 <= len(password) <= 256:
        raise ValueError('Password must be 14–256 characters')
    if role in {'Owner', 'Administrator'} and not mfa:
        raise ValueError('MFA required')
    enrollment_step = check_totp(mfa, code) if mfa else -1
    if enrollment_step is None:
        raise ValueError('Invalid MFA code')
    encoded = HASHER.hash(password)
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if role == 'Owner' and db.execute("SELECT 1 FROM users WHERE role='Owner'").fetchone():
            raise ValueError('Owner already exists')
        if role != 'Owner' and not db.execute("SELECT 1 FROM users WHERE role='Owner'").fetchone():
            raise ValueError('Create the Owner first')
        db.execute('INSERT INTO users(name,password,role,mfa,last_step) VALUES(?,?,?,?,?)', (name, encoded, role, mfa, enrollment_step))
        db.execute('INSERT INTO audit(created,event) VALUES(?,?)', (int(time.time()), 'Local account provisioned: '+name))

def login(store, name, password, code):
    if not isinstance(name, str) or not isinstance(password, str) or len(name)>40 or len(password)>256:
        return None
    now = int(time.time())
    # Global throttle: conservative local-only MVP; no trust in forwarded IPs.
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute("SELECT * FROM attempts WHERE key='global'").fetchone()
        if row and row['expires'] > now and row['count'] >= 10:
            return None
        if not row or row['expires'] <= now:
            db.execute("INSERT OR REPLACE INTO attempts VALUES('global',1,?)", (now+60,))
        else:
            db.execute("UPDATE attempts SET count=count+1 WHERE key='global'")
    user = store.one('SELECT * FROM users WHERE name=?', (name,))
    valid = check_password(user['password'] if user else DUMMY, password)
    if not user or not valid or not user['active']:
        return None
    if user['role'] in ('Owner','Administrator') and not user['mfa']:
        return None
    step = check_totp(user['mfa'], code) if user['mfa'] else None
    if user['mfa'] and step is None:
        return None
    token = secrets.token_urlsafe(32)
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        current = db.execute('SELECT * FROM users WHERE id=?', (user['id'],)).fetchone()
        if not current or not current['active'] or current['password'] != user['password'] or current['mfa'] != user['mfa'] or current['role'] != user['role']:
            return None
        if step is not None:
            if step <= current['last_step']:
                return None
            db.execute('UPDATE users SET last_step=? WHERE id=?',(step,user['id']))
        db.execute('DELETE FROM sessions WHERE expires<=?', (now,))
        db.execute('INSERT INTO sessions VALUES(?,?,?)',(digest(token),user['id'],now+8*3600))
        db.execute('INSERT INTO audit(created,actor,event) VALUES(?,?,?)',(now,user['id'],'Login'))
    return token

def identity(store, token):
    if not isinstance(token,str) or not 20 <= len(token) <= 100:
        return None
    return store.one('SELECT u.id,u.name,u.role FROM users u JOIN sessions s ON s.user_id=u.id WHERE s.digest=? AND s.expires>? AND u.active=1',(digest(token),int(time.time())))

def revoke(store, token):
    if isinstance(token,str):
        with store.connect() as db:
            db.execute('DELETE FROM sessions WHERE digest=?',(digest(token),))

def can_read(user, file):
    return bool(user and permits(user['role'],'read') and (user['id']==file['owner'] or permits(user['role'],'read_all')))


def set_account_active(store, name, active):
    """Trusted local operator only. Never expose this through a public route."""
    if not isinstance(active, bool):
        raise ValueError('Invalid account status')
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        user = db.execute('SELECT id,role FROM users WHERE name=?', (name,)).fetchone()
        if not user or user['role'] == 'Owner':
            raise ValueError('Unknown account or protected Owner')
        db.execute('UPDATE users SET active=? WHERE id=?', (int(active), user['id']))
        db.execute('DELETE FROM sessions WHERE user_id=?', (user['id'],))
        db.execute('INSERT INTO audit(created,event) VALUES(?,?)', (int(time.time()), 'Local account status changed: '+name))

def revoke_account(store, name):
    """Trusted local operator only."""
    with store.connect() as db:
        user = db.execute('SELECT id FROM users WHERE name=?', (name,)).fetchone()
        if not user:
            raise ValueError('Unknown account')
        db.execute('DELETE FROM sessions WHERE user_id=?', (user['id'],))
        db.execute('INSERT INTO audit(created,event) VALUES(?,?)', (int(time.time()), 'Local sessions revoked: '+name))


def reset_account(store, name, password, mfa=None, code=None):
    """Trusted OS operator recovery only; no HTTP route or implicit remote access.

    Privileged accounts require a newly verified authenticator. Revoke every
    existing session atomically. The account's role and active state are unchanged.
    """
    if not isinstance(name,str) or not isinstance(password,str) or not 14 <= len(password) <= 256:
        raise ValueError('Invalid name or password')
    existing=store.one('SELECT id,role,mfa FROM users WHERE name=?',(name,))
    if not existing:
        raise ValueError('Unknown account')
    if (existing['role'] in ('Owner','Administrator') or existing['mfa']) and not mfa:
        raise ValueError('MFA required for recovery')
    if mfa and mfa == existing['mfa']:
        raise ValueError('Use a new authenticator key')
    step=check_totp(mfa,code) if mfa else -1
    if step is None:
        raise ValueError('Invalid authenticator code')
    encoded=HASHER.hash(password)
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        current=db.execute('SELECT role,mfa FROM users WHERE id=?',(existing['id'],)).fetchone()
        if not current or tuple(current)!= (existing['role'],existing['mfa']):
            raise ValueError('Account changed during recovery')
        db.execute('UPDATE users SET password=?,mfa=?,last_step=? WHERE id=?',(encoded,mfa,step,existing['id']))
        db.execute('DELETE FROM sessions WHERE user_id=?',(existing['id'],))
        db.execute('INSERT INTO audit(created,event) VALUES(?,?)',(int(time.time()),'Local account recovered: '+name))
