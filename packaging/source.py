"""Produce a source-only ZIP from the explicit project file allowlist."""
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
import hashlib
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'artifacts'; OUT.mkdir(exist_ok=True)
files=[p for p in ROOT.iterdir() if p.is_file() and (p.suffix in {'.py','.md','.txt'} or p.name=='.gitignore')]
for folder in ('desktop','web','tests','scripts','packaging','.github'):
    files.extend(p for p in (ROOT/folder).rglob('*') if p.is_file() and not p.is_symlink() and '__pycache__' not in p.parts and p.suffix in {'.py','.html','.css','.js','.sh','.bat','.iss','.yml','.md','.txt'})
output=OUT/'PersonalServer-v1.0.0-Development-9-RC1-Source.zip'
with ZipFile(output,'w',ZIP_DEFLATED) as z:
    for p in sorted(set(files)): z.write(p,p.relative_to(ROOT))
with output.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
(OUT/'SHA256SUMS.txt').write_text(f'{digest}  {output.name}\n',encoding='utf-8')
print(output)
