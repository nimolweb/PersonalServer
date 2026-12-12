"""Reproducible source ZIP for a fixed checkout and Python/zlib version."""
from pathlib import Path
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED
import hashlib

ROOT=Path(__file__).resolve().parents[1]
NAME='PersonalServer-v1.0.0-NativeSecurity-Source.zip'

def source_zip(root=ROOT, output=None):
    root=Path(root);output=Path(output or root/'artifacts'/NAME)
    output.parent.mkdir(parents=True,exist_ok=True)
    files=[p for p in root.iterdir() if p.is_file() and not p.is_symlink() and (p.suffix in {'.py','.md','.txt'} or p.name=='.gitignore')]
    for folder in ('desktop','web','tests','scripts','packaging','.github'):
        files.extend(p for p in (root/folder).rglob('*') if p.is_file() and not p.is_symlink()
                     and not any(q.is_symlink() for q in p.parents if q!=root)
                     and '__pycache__' not in p.parts and p.suffix in {'.py','.html','.css','.js','.sh','.bat','.iss','.yml','.md','.txt'})
    with ZipFile(output,'w',compression=ZIP_DEFLATED,compresslevel=9) as z:
        for p in sorted(set(files),key=lambda p:p.relative_to(root).as_posix()):
            rel=p.relative_to(root).as_posix()
            info=ZipInfo(rel,date_time=(1980,1,1,0,0,0))
            info.create_system=3
            info.external_attr=(0o100755 if rel.startswith('scripts/') and p.suffix=='.sh' else 0o100644)<<16
            z.writestr(info,p.read_bytes(),compress_type=ZIP_DEFLATED,compresslevel=9)
    return output

if __name__=='__main__':
    output=source_zip()
    first=output.read_bytes()
    source_zip()
    if output.read_bytes()!=first: raise RuntimeError('Non-repeatable source ZIP')
    digest=hashlib.sha256(first).hexdigest()
    (output.parent/'SHA256SUMS.txt').write_text(f'{digest}  {output.name}\n',encoding='utf-8')
    print('Repeated source ZIP byte-for-byte identical:',digest)
