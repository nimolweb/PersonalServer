"""Require and independently hash every native development package."""
import argparse
import hashlib
import re
from pathlib import Path

PREFIX='PersonalServer-v1.0.0-'
EXPECTED={PREFIX+n for n in ('Development-9-RC1-Source.zip','Windows-x64-Setup.exe',
    'Windows-x64-Portable.zip','macOS-ARM64.dmg','macOS-x64.dmg','Linux-x64.tar.gz')}

def verify(root, output):
    root, output=Path(root),Path(output)
    seen={}
    for manifest in sorted(root.rglob('SHA256SUMS.txt')):
        if manifest.is_symlink():
            raise ValueError('Unexpected symlink')
        for line in manifest.read_text(encoding='utf-8').splitlines():
            match=re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9._-]+)',line)
            if not match:
                raise ValueError('Invalid checksum record')
            digest,name=match.groups()
            if name not in EXPECTED or name in seen:
                raise ValueError('Unexpected or duplicate package: '+name)
            path=manifest.parent/name
            if not path.is_file() or path.is_symlink() or not path.stat().st_size:
                raise ValueError('Missing or invalid package: '+name)
            with path.open('rb') as f:
                actual=hashlib.file_digest(f,'sha256').hexdigest()
            if actual!=digest:
                raise ValueError('Checksum mismatch: '+name)
            seen[name]=actual
    if set(seen)!=EXPECTED:
        raise ValueError('Missing required packages: '+', '.join(sorted(EXPECTED-set(seen))))
    output.mkdir(parents=True,exist_ok=True)
    (output/'SHA256SUMS.txt').write_text(''.join(f'{seen[n]}  {n}\n' for n in sorted(seen)),encoding='utf-8')
    print(f'Verified {len(seen)} packages. No publication performed.')
    return seen

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('packages'); p.add_argument('output')
    a=p.parse_args()
    verify(a.packages,a.output)
