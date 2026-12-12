"""Generate candidate SHA-256 locks from exact PyPI release metadata.

This is a review snapshot, not an independently approved trust root.
Never silently replace a reviewed hash lock in a release build.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path
from urllib.request import urlopen
from urllib.parse import urlsplit
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT=Path(__file__).resolve().parents[1]
LOCKS=('requirements-backend.lock.txt','requirements.lock.txt','requirements-tools.lock.txt')

def get(url,limit):
    if urlsplit(url).scheme!='https' or urlsplit(url).hostname not in ('pypi.org','files.pythonhosted.org'):
        raise ValueError('Unexpected package origin')
    with urlopen(url,timeout=30) as r:  # nosec B310: HTTPS allowlist
        if urlsplit(r.geturl()).scheme!='https' or urlsplit(r.geturl()).hostname not in ('pypi.org','files.pythonhosted.org'):
            raise ValueError('Unexpected package redirect')
        data=r.read(limit+1)
    if len(data)>limit: raise ValueError('Package response too large')
    return data

def release(name,version):
    if not re.fullmatch(r'[a-z0-9-]+',name) or not re.fullmatch(r'[a-zA-Z0-9.!+_-]+',version):
        raise ValueError('Invalid package identity')
    data=json.loads(get(f'https://pypi.org/pypi/{name}/{version}/json',16*1024*1024))
    if canonicalize_name(data['info']['name'])!=name or data['info']['version']!=version:
        raise ValueError('Package identity mismatch')
    files=[{'name':f['filename'],'url':f['url'],'sha256':f['digests']['sha256'],'kind':f['packagetype']}
           for f in data['urls'] if not f['yanked'] and f['packagetype'] in ('sdist','bdist_wheel')]
    if not files or any(not re.fullmatch('[a-f0-9]{64}',f['sha256']) for f in files):
        raise ValueError('No valid hashes for '+name)
    return {'name':name,'version':version,'files':sorted(files,key=lambda f:f['name']),
            'license_expression':data['info'].get('license_expression'),'license':data['info'].get('license')}

# Three tested wheels and the reviewed Intel sdist, no unreviewed additions.
REVIEWED_CRYPTO_HASHES=frozenset(["17805e0fa1d90997b0841d4091e7f96b333af9ad5807f6dfee3ea2e630f5ed54","1f763c5bcb70bd3edcf94ba085ea576de3e1f8ca77703b7c06838a67762d7483","4cff43c6fde29acf0466adca952a9be5832e08fc4486d2e2bc500578b15c4854","bd30acaa76c9f3a0037cb2a9250558bf207b98b9fc97dc1322654986f8a789c2"])

def selected_hashes(name,version,record):
    available={f['sha256'] for f in record['files']}
    if (name,version)==('cryptography','51.0.1'):
        if not REVIEWED_CRYPTO_HASHES<=available:
            raise ValueError('Reviewed cryptography archive is missing or changed')
        available=REVIEWED_CRYPTO_HASHES
    return sorted(available)

def generate(out):
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    catalog={}
    for filename in LOCKS:
        lines=[]
        for line in (ROOT/filename).read_text(encoding='utf-8').splitlines():
            line=line.strip()
            if not line or line.startswith('#'): continue
            if line.startswith('-r '):
                lines.append(line.replace('.lock.txt','.hash.txt'));continue
            req=Requirement(line);name=canonicalize_name(req.name)
            version=str(req.specifier).removeprefix('==')
            if len(req.specifier)!=1 or str(req.specifier)!='=='+version or '*' in version:
                raise ValueError('Nonexact pin: '+line)
            key=name+'=='+version
            if key not in catalog: catalog[key]=release(name,version)
            hashes=selected_hashes(name,version,catalog[key])
            lines.append(line+' '+' '.join('--hash=sha256:'+h for h in hashes))
        (out/filename.replace('.lock.txt','.hash.txt')).write_text('\n'.join(lines)+'\n',encoding='utf-8',newline='\n')
    (out/'pypi-release-files.json').write_text(json.dumps(catalog,indent=2),encoding='utf-8')
    print('Generated candidate hashes for',len(catalog),'exact releases')
    return catalog

def verify_lock_digests(out,manifest=ROOT/'dependency-hash-lock-digests.txt'):
    expected={name.replace('.lock.txt','.hash.txt') for name in LOCKS}
    seen=set()
    for line in Path(manifest).read_text(encoding='utf-8').splitlines():
        match=re.fullmatch(r'([0-9a-f]{64})  ([a-z-]+\.hash\.txt)',line)
        if not match: raise ValueError('Invalid lock digest manifest')
        digest,name=match.groups()
        if name not in expected or name in seen: raise ValueError('Unexpected lock digest')
        if hashlib.sha256((Path(out)/name).read_bytes()).hexdigest()!=digest:
            raise ValueError('Dependency hash set changed: '+name+'; review a new snapshot before updating the manifest')
        seen.add(name)
    if seen!=expected: raise ValueError('Incomplete lock digest manifest')
    print('All three generated hash locks match the committed SHA-256 anchors.')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('output');p.add_argument('--verify',action='store_true')
    a=p.parse_args();generate(a.output)
    if a.verify: verify_lock_digests(a.output)
