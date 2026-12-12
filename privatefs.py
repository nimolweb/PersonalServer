"""Windows private application ACLs, restricted to a dedicated data directory."""
import os
import re
import stat
from pathlib import Path

ROOT_NAMES={'instance.lock','server.sqlite3','server.sqlite3-journal','server.sqlite3-wal','server.sqlite3-shm','cloudflare.token','files'}

def plain_path(path):
    path=Path(path)
    info=path.lstat()
    if path.is_symlink() or getattr(info,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0x400):
        raise ValueError('Reparse points and symbolic links are not supported in private data')
    if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
        raise ValueError('Invalid private data item')
    if stat.S_ISREG(info.st_mode) and info.st_nlink>1:
        raise ValueError('Hardlinked private files are not supported')
    return path

def _sids():
    import win32api
    import win32con
    import win32security as w
    token=w.OpenProcessToken(win32api.GetCurrentProcess(),win32con.TOKEN_QUERY)
    try: user=w.GetTokenInformation(token,w.TokenUser)[0]
    finally: token.Close()
    return user,w.ConvertStringSidToSid('S-1-5-18')

def windows_private(path,protect=False,owner_only=False):
    """Protect or verify a known Windows file/directory; never accept a null DACL."""
    if os.name!='nt': return
    path=plain_path(path)
    try:
        import win32security as w
        import ntsecuritycon as n
        import pywintypes
    except ImportError as exc:
        raise ValueError('Windows ACL support is missing') from exc
    try:
        user,system=_sids()
        allowed={w.ConvertSidToStringSid(s) for s in (user,system)}
        owner_allowed=allowed|{'S-1-5-32-544'}  # trusted local administrators
        info=w.GetNamedSecurityInfo(str(path),w.SE_FILE_OBJECT,w.OWNER_SECURITY_INFORMATION|w.DACL_SECURITY_INFORMATION)
        if w.ConvertSidToStringSid(info.GetSecurityDescriptorOwner()) not in owner_allowed:
            raise ValueError('Private data must be owned by this account, SYSTEM or local Administrators')
        if owner_only: return
        if protect:
            acl=w.ACL()
            flags=3 if path.is_dir() else 0  # OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
            for sid in (user,system):
                acl.AddAccessAllowedAceEx(w.ACL_REVISION,flags,n.FILE_ALL_ACCESS,sid)
            w.SetNamedSecurityInfo(str(path),w.SE_FILE_OBJECT,
                w.DACL_SECURITY_INFORMATION|w.PROTECTED_DACL_SECURITY_INFORMATION,None,None,acl,None)
            info=w.GetNamedSecurityInfo(str(path),w.SE_FILE_OBJECT,w.OWNER_SECURITY_INFORMATION|w.DACL_SECURITY_INFORMATION)
        dacl=info.GetSecurityDescriptorDacl()
        if dacl is None: raise ValueError('Unsafe null Windows DACL')
        found=set()
        for i in range(dacl.GetAceCount()):
            header,mask,sid=dacl.GetAce(i)
            sid=w.ConvertSidToStringSid(sid)
            if header[0]!=0 or sid not in allowed: raise ValueError('Unsafe Windows private data ACL')
            if mask&n.FILE_ALL_ACCESS==n.FILE_ALL_ACCESS: found.add(sid)
        if found!=allowed: raise ValueError('Required Windows ACL entries missing')
        if protect and not info.GetSecurityDescriptorControl()[0]&0x1000:
            raise ValueError('Windows ACL inheritance was not disabled')
    except pywintypes.error as exc:
        raise ValueError('Cannot enforce Windows private data ACL; use a dedicated local NTFS folder') from exc

def protect_root(root):
    """Validate the complete known inventory before changing any Windows ACL."""
    if os.name!='nt': return
    root=plain_path(root)
    if not root.is_dir(): raise ValueError('Private data must be a directory')
    children=list(root.iterdir())
    if any(p.name not in ROOT_NAMES for p in children):
        raise ValueError('Choose a dedicated Personal Server directory, not an existing unrelated folder')
    files=[]
    for p in children:
        plain_path(p)
        if p.name=='files':
            if not p.is_dir(): raise ValueError('Invalid file storage directory')
            for item in p.iterdir():
                plain_path(item)
                if not item.is_file() or not re.fullmatch('[0-9a-f]{48}',item.name):
                    raise ValueError('Unexpected private file inventory')
                files.append(item)
        elif not p.is_file(): raise ValueError('Invalid private data file')
    for p in [root]+children+files: windows_private(p,owner_only=True)
    windows_private(root,True)
    for p in children+files: windows_private(p,True)
