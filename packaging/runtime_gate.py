"""Fail closed when a native build differs from the reviewed runtime."""
import json
import platform
import ssl
import sqlite3
import subprocess
from pathlib import Path
from packaging.version import Version

def verify():
    import cryptography
    from cryptography.hazmat.backends.openssl.backend import backend
    system=platform.system()
    intel=system=='Darwin' and platform.machine()=='x86_64'
    py=Version(platform.python_version())
    if system in ('Windows','Darwin'):
        if py!=Version('3.14.11'):
            raise RuntimeError('Native candidate requires tested CPython 3.14.11')
        if not Version('3.5.10')<=Version(ssl.OPENSSL_VERSION.split()[1])<Version('3.6'):
            raise RuntimeError('CPython OpenSSL outside reviewed patch series')
        if Version(sqlite3.sqlite_version)<Version('3.50.4'):
            raise RuntimeError('CPython SQLite below reviewed version')
    elif system=='Linux':
        if py.release[:2]!=(3,12): raise RuntimeError('Linux candidate requires Ubuntu system Python 3.12')
        floors={'libpython3.12-minimal':'3.12.3-1ubuntu0.18','libpython3.12-stdlib':'3.12.3-1ubuntu0.18',
                'libpython3.12t64':'3.12.3-1ubuntu0.18','python3.12-minimal':'3.12.3-1ubuntu0.18',
                'python3.12':'3.12.3-1ubuntu0.18','libssl3t64':'3.0.13-0ubuntu3.18',
                'libsqlite3-0':'3.45.1-1ubuntu2.12'}
        for name,floor in floors.items():
            version=subprocess.check_output(['dpkg-query','-W','-f=${Version}',name],text=True,timeout=15).strip()
            subprocess.run(['dpkg','--compare-versions',version,'ge',floor],check=True,timeout=15)
    else: raise RuntimeError('Unsupported native build target')
    if cryptography.__version__!='51.0.1': raise RuntimeError('Unexpected cryptography version')
    crypto_ssl=backend.openssl_version_text()
    report={'python':str(py),'platform':platform.platform(),'python_ssl':ssl.OPENSSL_VERSION,
            'sqlite':sqlite3.sqlite_version,'cryptography':cryptography.__version__,
            'cryptography_openssl':crypto_ssl}
    if intel:
        if not Version('3.5.10')<=Version(crypto_ssl.split()[1])<Version('3.6'):
            raise RuntimeError('Intel OpenSSL outside reviewed 3.5 LTS patch series')
        import cryptography.hazmat.bindings._rust as binding
        links=subprocess.check_output(['otool','-L',binding.__file__],text=True,timeout=30).splitlines()[1:]
        if any('libssl' in line or 'libcrypto' in line for line in links):
            raise RuntimeError('Unexpected dynamic Intel OpenSSL linkage')
        report['intel_binding_linkage']=links
    elif not crypto_ssl.startswith('OpenSSL 4.1.1 '):
        raise RuntimeError('Unexpected embedded OpenSSL wheel runtime')
    print('Patched runtime gate passed:',json.dumps(report),flush=True)
    evidence=Path(__file__).resolve().parents[1]/'supply-chain'
    if evidence.is_dir():
        (evidence/'runtime-gate.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    return report

if __name__=='__main__': verify()
