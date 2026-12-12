"""Experimental upgrade checks; never change release locks or package installers."""
import argparse
import hashlib
import json
import os
import shutil
import platform
import sqlite3
import ssl
import subprocess
import sys
from pathlib import Path
from urllib.request import urlopen

ROOT=Path(__file__).resolve().parents[1]
SOURCE_HASH='1f763c5bcb70bd3edcf94ba085ea576de3e1f8ca77703b7c06838a67762d7483'
PYTHON_SOURCE_HASH='b5796915dc45ff745cfb4e990a7e7c93d6f546328a102ce31448d69ebc37575c'

def run(*args):
    subprocess.run([sys.executable,*args],cwd=ROOT,check=True,timeout=1800)

def source_evidence():
    # The reviewed source archive is not executed. Intel requires a separate
    # controlled source-build toolchain and static OpenSSL verification.
    sys.path.insert(0,str(ROOT/'packaging'))
    from hash_inputs import release,get
    info=release('cryptography','51.0.1')
    item=next(f for f in info['files'] if f['name']=='cryptography-51.0.1.tar.gz')
    if item['sha256']!=SOURCE_HASH: raise RuntimeError('Cryptography source hash changed')
    if hashlib.sha256(get(item['url'],8*1024*1024)).hexdigest()!=SOURCE_HASH:
        raise RuntimeError('Cryptography source archive mismatch')
    url='https://www.python.org/ftp/python/3.12.16/Python-3.12.16.tar.xz'
    with urlopen(url,timeout=60) as response:
        if response.geturl()!=url: raise RuntimeError('Unexpected Python source redirect')
        raw=response.read(32*1024*1024+1)
    if len(raw)>32*1024*1024 or hashlib.sha256(raw).hexdigest()!=PYTHON_SOURCE_HASH:
        raise RuntimeError('CPython source archive mismatch')
    print('Verified reviewed cryptography 51.0.1 and CPython 3.12.16 source archives; neither built nor installed.')

def evaluate(desktop=False):
    from hash_inputs import verify_lock_digests
    base=ROOT/'hash-evidence'
    verify_lock_digests(base)
    # Replace exactly one entry in a temporary copy after verifying the original
    # full lock anchors. Do not edit committed production requirements.
    lines=(base/'requirements-backend.hash.txt').read_text(encoding='utf-8').splitlines()
    matches=[i for i,line in enumerate(lines) if line.startswith(('cryptography==50.0.2 ','cryptography==51.0.1 '))]
    if len(matches)!=1: raise RuntimeError('Unexpected baseline cryptography pin')
    upgrade=[line for line in (ROOT/'requirements-crypto-evaluation.txt').read_text().splitlines() if line.startswith('cryptography==51.0.1 ')]
    if len(upgrade)!=1: raise RuntimeError('Unexpected evaluation lock')
    intel=platform.system()=='Darwin' and platform.machine()=='x86_64'
    if intel:
        if not desktop or os.environ.get('OPENSSL_STATIC')!='1' or not os.environ.get('OPENSSL_DIR'):
            raise RuntimeError('Intel evaluation requires explicit static source-build configuration')
        upgrade=[f'cryptography==51.0.1 --hash=sha256:{SOURCE_HASH}']
    lines[matches[0]]=upgrade[0]
    (base/'evaluation-backend.hash.txt').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    selected=base/'evaluation-backend.hash.txt'
    if desktop:
        selected=base/'evaluation-desktop.hash.txt'
        text=(base/'requirements.hash.txt').read_text(encoding='utf-8')
        if text.count('-r requirements-backend.hash.txt')!=1:
            raise RuntimeError('Unexpected desktop dependency include')
        selected.write_text(text.replace('-r requirements-backend.hash.txt','-r evaluation-backend.hash.txt'),encoding='utf-8')
    run('-m','pip','install','--force-reinstall','--require-hashes',
        '--no-binary' if intel else '--only-binary','cryptography',
        '-r',str(selected),'-r',str(base/'requirements-tools.hash.txt'))
    run('-m','pip','check')
    run('-m','pytest','-q')
    import cryptography
    from cryptography.hazmat.backends.openssl.backend import backend
    report={'python':sys.version.split()[0],'platform':platform.platform(),'python_ssl':ssl.OPENSSL_VERSION,
            'sqlite':sqlite3.sqlite_version,'cryptography':cryptography.__version__,
            'cryptography_openssl':backend.openssl_version_text(),
            'scope':'Experimental desktop/native candidate; no promotion' if desktop else 'Experimental backend tests only; no native packaging or GUI certification'}
    if report['cryptography']!='51.0.1':
        raise RuntimeError('Unexpected cryptography version')
    if intel:
        from packaging.version import Version
        import cryptography.hazmat.bindings._rust as binding
        version=Version(report['cryptography_openssl'].split()[1])
        if not Version('3.5.10')<=version<Version('3.6'):
            raise RuntimeError('Intel OpenSSL outside reviewed 3.5 LTS patch series')
        links=subprocess.check_output(['otool','-L',binding.__file__],text=True,timeout=30)
        if any('libssl' in line or 'libcrypto' in line for line in links.splitlines()[1:]):
            raise RuntimeError('Intel binding unexpectedly links dynamic OpenSSL')
        report['intel_binding_linkage']=links.splitlines()[1:]
        report['openssl_dir']=os.environ['OPENSSL_DIR']
        report['rustc']=subprocess.check_output(['rustc','--version'],text=True,timeout=30).strip()
        report['cargo']=subprocess.check_output(['cargo','--version'],text=True,timeout=30).strip()
    elif not report['cryptography_openssl'].startswith('OpenSSL 4.1.1 '):
        raise RuntimeError('Unexpected cryptography runtime: '+str(report))
    if desktop:
        # Inventory the temporary evaluation locks rather than editing the
        # verified baseline. All unchanged direct/transitive versions remain pinned.
        from inventory import inventory
        locks=base/'evaluation-locks'
        locks.mkdir(exist_ok=True)
        for name in ('requirements-backend.lock.txt','requirements.lock.txt','requirements-tools.lock.txt'):
            text=(ROOT/name).read_text(encoding='utf-8')
            if name=='requirements-backend.lock.txt':
                if text.count('cryptography==50.0.2')+text.count('cryptography==51.0.1')!=1: raise RuntimeError('Unexpected baseline pin')
                text=text.replace('cryptography==50.0.2','cryptography==51.0.1')
            (locks/name).write_text(text,encoding='utf-8')
        inventory(ROOT/'supply-chain',lock_root=locks)
        run('-m','pip_audit','--no-deps','--disable-pip','-r','supply-chain/audit-requirements.txt','-f','json','-o','supply-chain/vulnerability-audit.json')
    (ROOT/'runtime-evaluation.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--sources',action='store_true');p.add_argument('--desktop',action='store_true')
    a=p.parse_args()
    if a.sources: source_evidence()
    else: evaluate(a.desktop)
