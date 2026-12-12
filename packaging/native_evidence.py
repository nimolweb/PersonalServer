"""Read-only native provenance evidence. Not a redistribution approval."""
import ast
import hashlib
import importlib.metadata as md
import json
import platform
import re
import sqlite3
import ssl
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

NATIVE_MAGICS={b'\x7fELF',b'\xfe\xed\xfa\xce',b'\xce\xfa\xed\xfe',
               b'\xfe\xed\xfa\xcf',b'\xcf\xfa\xed\xfe',b'\xca\xfe\xba\xbe',b'\xbe\xba\xfe\xca'}

def native_candidate(path):
    if path.is_symlink() or not path.is_file(): return False
    with path.open('rb') as f: magic=f.read(4)
    return magic in NATIVE_MAGICS or magic.startswith(b'MZ') or path.suffix.lower() in ('.dll','.dylib','.pyd','.exe') or '.so.' in path.name or path.suffix=='.so'

def sha(path):
    with Path(path).open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def sources(analysis):
    """Index PyInstaller TOC source paths by destination basename, not module guesses."""
    result=defaultdict(set)
    def walk(node):
        if not isinstance(node,(list,tuple)): return
        if len(node)==3 and all(isinstance(x,str) for x in node):
            dest,source,kind=node
            if kind in ('BINARY','EXTENSION','DATA','EXECUTABLE'):
                p=Path(source)
                if p.is_absolute() and p.is_file():
                    result[Path(dest.replace('\\','/')).name.casefold()].add((dest.replace('\\','/'),str(p.resolve())))
        else:
            for item in node: walk(item)
    if Path(analysis).is_file(): walk(ast.literal_eval(Path(analysis).read_text(encoding='utf-8')))
    return result

def source_match(relative,index):
    candidates=index.get(Path(relative).name.casefold(),set())
    exact={s for d,s in candidates if relative==d or relative.endswith('/'+d)}
    choices=exact or {s for _,s in candidates}
    if len(choices)==1: return next(iter(choices)),('destination suffix' if exact else 'unique destination basename')
    return None,('ambiguous TOC matches' if choices else 'no TOC match')

def command(*args):
    try:
        r=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                         text=True,encoding='utf-8',errors='replace',timeout=12,check=False)
        return r.stdout if r.returncode==0 else ''
    except (OSError,subprocess.TimeoutExpired): return ''

def dpkg_owner(source):
    """Resolve exact installed path ownership, allowing Ubuntu usrmerge aliases."""
    candidates=[source]
    if source.startswith('/usr/lib/'): candidates.append(source[4:])
    elif source.startswith('/lib/'): candidates.append('/usr'+source)
    found=set()
    for path in candidates:
        for line in command('dpkg-query','-S','--',path).splitlines():
            if ': ' not in line: continue
            owners,location=line.split(': ',1)
            if location!=path: continue
            found.update(p.strip() for p in owners.split(',') if re.fullmatch(r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?',p.strip()))
    return sorted(found)

def notice(source,target):
    p=Path(source)
    if not p.is_file() or p.stat().st_size>4*1024*1024: return None
    target=Path(target);target.parent.mkdir(parents=True,exist_ok=True)
    target.write_bytes(p.read_bytes())
    return {'file':target.name,'sha256':sha(target)}

def collect(payload,output,analysis):
    payload=Path(payload);out=Path(output);out.mkdir(parents=True,exist_ok=True)
    index=sources(analysis);system=platform.system()
    records=[];packages={};distribution_paths={}
    for dist in md.distributions():
        name=dist.metadata.get('Name')
        if not name: continue
        for entry in dist.files or []:
            p=dist.locate_file(entry)
            if p.is_file():
                distribution_paths.setdefault(str(p.resolve()),set()).add((name,dist.version))
    for path in sorted(payload.rglob('*')):
        if not native_candidate(path): continue
        relative=path.relative_to(payload).as_posix()
        source,match=source_match(relative,index)
        row={'path':relative,'sha256':sha(path),'source_match':match,'review_required':True}
        if source:
            row.update(source_path=source,source_sha256=sha(source))
            row['unchanged_source_bytes']=row['sha256']==row['source_sha256']
            row['python_record_candidates']=[{'name':n,'version':v} for n,v in sorted(distribution_paths.get(source,set()))]
            if system=='Linux':
                owners=dpkg_owner(source);row['dpkg_owners']=owners
                for owner in owners:
                    if owner in packages: continue
                    version=command('dpkg-query','-W','-f=${Version}',owner).strip()
                    pkg=owner.split(':')[0]
                    copied=notice(Path('/usr/share/doc')/pkg/'copyright',out/'native-notices'/owner.replace(':','_')/'copyright')
                    packages[owner]={'version':version or None,'notice':copied,'review_required':True}
        if system=='Windows':
            try:
                import win32api
                info=win32api.GetFileVersionInfo(str(path),'\\')
                a,b=info['FileVersionMS'],info['FileVersionLS']
                row['windows_file_version']='.'.join(map(str,(a>>16,a&65535,b>>16,b&65535)))
            except Exception: pass  # PE binaries need not carry version resources.
        elif system=='Darwin':
            linked=command('otool','-L',str(path))
            if linked: row['linked_libraries']=linked.splitlines()[1:]
        records.append(row)
    runtime={'python':sys.version.split()[0],'platform':platform.platform(),
             'python_ssl':ssl.OPENSSL_VERSION,'sqlite':sqlite3.sqlite_version}
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
        runtime['cryptography_openssl']=backend.openssl_version_text()
    except ImportError: pass
    for candidate in (Path(sys.base_prefix)/'LICENSE.txt',Path(sys.base_prefix)/'LICENSE'):
        copied=notice(candidate,out/'native-notices'/'cpython'/'LICENSE.txt')
        if copied: runtime['cpython_notice']=copied;break
    report={'platform':system,'runtime':runtime,'native_candidates':len(records),
            'source_matched':sum('source_path' in r for r in records),
            'unattributed':[r['path'] for r in records if 'source_path' not in r],
            'dpkg_packages':packages,'files':records,
            'limitations':'TOC path correlation is evidence, not proof of redistribution rights. PyInstaller may transform bytes. Static libraries, nonbinary resources, vendor terms and corresponding source obligations require separate review. No file is executed by this collector.'}
    (out/'native-provenance.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('Native provenance:',len(records),'candidates,',report['source_matched'],'TOC source matches,',len(packages),'dpkg packages')
    return report
