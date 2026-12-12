"""Windows 10+/Server 2016+ system UCRT policy for the frozen app only."""
import re
from pathlib import Path

def java_path(value,homes=()):
    norm=lambda v:v.strip().strip('"').replace('/','\\').rstrip('\\').casefold()
    path=norm(value)
    if any(path==norm(h) or path.startswith(norm(h)+'\\') for h in homes if h and norm(h)): return True
    return bool(re.search(r'(?:^|\\)(?:java(?:_temurin[^\\]*)?|jdk(?:[-_][^\\]*)?|jre(?:[-_][^\\]*)?)(?:\\|$)',path))

def clean_path(value,homes=()):
    return ';'.join(p for p in value.split(';') if p.strip() and not java_path(p,homes))

def system_ucrt(name):
    return name.casefold()=='ucrtbase.dll' or bool(re.fullmatch(r'api-ms-win-(?:crt|core)-[a-z0-9-]+\.dll',name.casefold()))

def remove_local_ucrt(payload):
    """Only top-level frozen runtime copies, never system or installed SDK files."""
    payload=Path(payload)
    if payload.is_symlink(): raise ValueError('Unexpected payload symlink')
    removed=[]
    for folder in (payload,payload/'_internal'):
        if not folder.is_dir(): continue
        if folder.is_symlink(): raise ValueError('Unexpected frozen runtime symlink')
        for p in sorted(folder.iterdir()):
            if not system_ucrt(p.name): continue
            if p.is_symlink() or not p.is_file(): raise ValueError('Unexpected UCRT file type')
            removed.append(p.relative_to(payload).as_posix())
            p.unlink()
    return removed

def verify_provenance(report,homes=()):
    for item in report['files']:
        if system_ucrt(Path(item['path']).name):
            raise ValueError('App-local system runtime remains: '+item['path'])
        if java_path(item.get('source_path',''),homes):
            raise ValueError('Unexpected Java SDK source: '+item['path'])
