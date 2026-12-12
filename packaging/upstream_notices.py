"""Collect exact-release notices from verified PyPI sdists without extracting code."""
import hashlib
import io
import json
from pathlib import Path,PurePosixPath
import tarfile
import zipfile
import sys
from hash_inputs import get

GAPS={'clr-loader','mdurl','packageurl-python','pip-requirements-parser','proxy-tools','pyobjc-core',
      'pyobjc-framework-security','pyobjc-framework-uniformtypeidentifiers'}
LIMIT=64*1024*1024

def is_notice(name):
    name=name.lower()
    return name.startswith(('license','licence','copying','notice')) or name.endswith(('.license','.licence'))

def collect(catalog,out):
    out=Path(out);out.mkdir(parents=True,exist_ok=True);reports=[]
    for record in catalog.values():
        if record['name'] not in GAPS: continue
        report={'name':record['name'],'version':record['version'],'files':[],'review_required':True}
        try:
            src=next(f for f in record['files'] if f['kind']=='sdist')
            report.update(source=src['url'],sha256=src['sha256'])
            raw=get(src['url'],LIMIT)
            if hashlib.sha256(raw).hexdigest()!=src['sha256']: raise ValueError('Source digest mismatch')
            def save(name,read,size):
                p=PurePosixPath(name)
                if p.is_absolute() or '..' in p.parts or '\\' in name or len(p.parts)>4: return
                if not is_notice(p.name) or size>1024*1024: return
                if len(report['files'])>=50: raise ValueError('Notice count exceeds limit')
                data=read()
                if len(data)!=size: raise ValueError('Notice size mismatch')
                target=out/record['name']/Path(*p.parts[1:])
                target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data)
                report['files'].append({'path':target.relative_to(out).as_posix(),'sha256':hashlib.sha256(data).hexdigest()})
            if src['name'].endswith('.zip'):
                with zipfile.ZipFile(io.BytesIO(raw)) as z:
                    for m in z.infolist():
                        if not m.is_dir(): save(m.filename,lambda:z.read(m),m.file_size)
            else:
                with tarfile.open(fileobj=io.BytesIO(raw),mode='r:*') as z:
                    for m in z:
                        if m.isfile(): save(m.name,lambda:z.extractfile(m).read(),m.size)
            if not report['files']: report['error']='No notice found in exact-version sdist'
        except (StopIteration,OSError,ValueError,tarfile.TarError,zipfile.BadZipFile) as exc:
            report['error']=str(exc)[:300]
        reports.append(report)
    (out/'upstream-notices.json').write_text(json.dumps(reports,indent=2),encoding='utf-8')
    print('Exact-release notice evidence:',sum(bool(r['files']) for r in reports),'of',len(reports))
    return reports

if __name__=='__main__':
    collect(json.loads(Path(sys.argv[1]).read_text(encoding='utf-8')),sys.argv[2])
