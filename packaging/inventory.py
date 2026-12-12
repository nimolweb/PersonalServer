"""Inventory exact installed Python locks; no secret collection or network calls."""
import argparse
import importlib.metadata as md
import json
import platform
import sys
from pathlib import Path
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT=Path(__file__).resolve().parents[1]

def read_lock(path):
    entries={}
    for line in path.read_text(encoding='utf-8').splitlines():
        line=line.strip()
        if not line or line.startswith('#'): continue
        if line.startswith('-r '):
            entries.update(read_lock(path.parent/line[3:]))
            continue
        req=Requirement(line)
        if req.marker and not req.marker.evaluate(): continue
        if len(req.specifier)!=1 or not str(req.specifier).startswith('==') or '*' in str(req.specifier):
            raise ValueError('Unpinned dependency: '+line)
        entries[canonicalize_name(req.name)]=req
    return entries

def inventory(output,backend=False,lock_root=ROOT):
    output=Path(output); output.mkdir(parents=True,exist_ok=True)
    lock_root=Path(lock_root)
    runtime=read_lock(lock_root/('requirements-backend.lock.txt' if backend else 'requirements.lock.txt'))
    tools=read_lock(lock_root/'requirements-tools.lock.txt')
    entries={**runtime,**tools}
    records=[]; components=[]; dependencies=[]; missing=[]
    for name,req in sorted(entries.items()):
        dist=md.distribution(name)
        if not req.specifier.contains(dist.version,prereleases=True):
            raise ValueError('Installed version mismatch: '+name+' '+dist.version)
        meta=dist.metadata; ref=f'pkg:pypi/{name}@{dist.version}'
        expr=meta.get('License-Expression')
        declared=expr or meta.get('License') or '; '.join(x for x in meta.get_all('Classifier',[]) if x.startswith('License ::'))
        notices=[]
        for file in dist.files or []:
            parts=file.parts
            if not parts or file.is_absolute() or '..' in parts or not parts[0].endswith('.dist-info'): continue
            if not any(x.lower().startswith(('license','licence','copying','notice')) for x in parts[1:]): continue
            actual=dist.locate_file(file)
            if not actual.is_file(): continue
            if actual.stat().st_size>2*1024*1024:
                missing.append(name+': oversized notice '+str(file)); continue
            target=output/'notices'/name/Path(*parts[1:])
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(actual.read_bytes())
            notices.append(str(target.relative_to(output)).replace('\\','/'))
        records.append({'name':name,'version':dist.version,'scope':'runtime' if name in runtime else 'tools',
                        'license_expression':expr,'declared_license':declared or None,'notice_files':notices,
                        'review_required':not bool(declared and notices)})
        component={'type':'library','name':name,'version':dist.version,'bom-ref':ref,'purl':ref,
                   'properties':[{'name':'personalserver:scope','value':'runtime' if name in runtime else 'tools'}]}
        if expr: component['licenses']=[{'expression':expr}]
        elif declared: component['licenses']=[{'license':{'name':declared[:1000]}}]
        components.append(component)
        refs=set()
        for raw in dist.requires or []:
            dep=Requirement(raw)
            extras={''}|set(req.extras)
            if dep.marker and not any(dep.marker.evaluate({'extra':e}) for e in extras): continue
            key=canonicalize_name(dep.name)
            if key not in entries:
                missing.append(name+' requires unpinned '+key); continue
            version=md.version(key)
            if not dep.specifier.contains(version,prereleases=True):
                missing.append(name+' incompatible '+key+' '+version)
            refs.add(f'pkg:pypi/{key}@{version}')
        dependencies.append({'ref':ref,'dependsOn':sorted(refs)})
    (output/'licenses.json').write_text(json.dumps(records,indent=2,ensure_ascii=False),encoding='utf-8')
    (output/'sbom.cdx.json').write_text(json.dumps({'bomFormat':'CycloneDX','specVersion':'1.6','version':1,
        'metadata':{'component':{'type':'application','name':'Personal Server','version':'1.0.0-pre-release'},
                    'properties':[{'name':'personalserver:scope','value':'installed pinned Python dependencies, not a complete frozen binary inventory'},
                                  {'name':'personalserver:platform','value':platform.platform()},
                                  {'name':'personalserver:python','value':sys.version.split()[0]}]},
        'components':components,'dependencies':dependencies},indent=2),encoding='utf-8')
    (output/'audit-requirements.txt').write_text(''.join(f'{r["name"]}=={r["version"]}\n' for r in records),encoding='utf-8')
    (output/'review.txt').write_text('\n'.join(missing+[r['name']+': license evidence needs review' for r in records if r['review_required']]),encoding='utf-8')
    print(f'Inventoried {len(records)} pinned Python distributions; {sum(r["review_required"] for r in records)} require license review.')
    if missing: raise ValueError('Incomplete lock or notice inventory: '+ '; '.join(missing))
    return records

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('output');p.add_argument('--backend',action='store_true')
    a=p.parse_args();inventory(a.output,a.backend)
