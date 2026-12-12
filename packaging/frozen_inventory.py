"""Hash frozen payload and reconcile bundled metadata with Python build inventory."""
import ast
import email
import hashlib
import importlib.metadata as md
import json
import os
from pathlib import Path
from packaging.utils import canonicalize_name
import platform

# Observed metadata in the previous candidate, not blanket trust of extras.
EXTRA_EXPECTED={'importlib-metadata':'8.7.1'}
LINUX_EXTRA={'attrs':'23.2.0','service-identity':'24.1.0'}

def reconcile(root,output,analysis=None):
    root=Path(root);out=Path(output);out.mkdir(parents=True,exist_ok=True)
    baseline=json.loads((out/'licenses.json').read_text(encoding='utf-8'))
    known={r['name']:r for r in baseline}
    files=[]; found={}; unknown=[]; mismatch=[]; extra_records=[]; unexpected=[]
    for p in sorted(root.rglob('*')):
        rel=p.relative_to(root).as_posix()
        if p.is_symlink():
            files.append({'path':rel,'symlink':os.readlink(p)})
            continue
        if not p.is_file(): continue
        with p.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
        files.append({'path':rel,'size':p.stat().st_size,'sha256':digest})
        if p.name=='METADATA' and p.parent.name.endswith('.dist-info'):
            meta=email.message_from_bytes(p.read_bytes())
            if meta['Name'] and meta['Version']:
                name=canonicalize_name(meta['Name'])
                found[name]={'name':name,'version':meta['Version'],'evidence':'bundled METADATA','metadata_path':rel,
                             'declared_license':meta.get('License-Expression') or meta.get('License') or '; '.join(x for x in meta.get_all('Classifier',[]) if x.startswith('License ::'))}
    # PyInstaller's analysis includes source paths for code inside its executable/PYZ.
    # Match exact installed distribution RECORD paths rather than guessing from module names.
    if analysis and Path(analysis).is_file():
        paths={}
        for dist in md.distributions():
            name=dist.metadata.get('Name')
            if not name: continue
            for item in dist.files or []:
                try: paths[str(dist.locate_file(item).resolve())]=(canonicalize_name(name),dist.version)
                except OSError: pass
        def walk(obj):
            if isinstance(obj,(tuple,list)):
                if len(obj)==3 and all(isinstance(x,str) for x in obj):
                    if obj[2] in ('PYMODULE','EXTENSION','BINARY','DATA'):
                        key=paths.get(str(Path(obj[1]).resolve()))
                        if key and key[0] not in found:
                            found[key[0]]={'name':key[0],'version':key[1],'evidence':'PyInstaller analysis + installed RECORD'}
                else:
                    for child in obj: walk(child)
        walk(ast.literal_eval(Path(analysis).read_text(encoding='utf-8')))
    components=[]
    for name,item in sorted(found.items()):
        ref=f'pkg:pypi/{name}@{item["version"]}'
        if name not in known:
            unknown.append(item)
            expected={**EXTRA_EXPECTED,**(LINUX_EXTRA if platform.system()=='Linux' else {})}
            if expected.get(name)!=item['version']: unexpected.append(item)
            source='setuptools vendor metadata' if name=='importlib-metadata' and '/setuptools/_vendor/' in '/'+item.get('metadata_path','') else 'OS-managed candidate' if name in LINUX_EXTRA and platform.system()=='Linux' else 'unattributed'
            extra_records.append({**item,'provenance':source,'review_required':True})
        elif known[name]['version']!=item['version']: mismatch.append(item)
        component={'type':'library','name':name,'version':item['version'],'bom-ref':ref,'purl':ref,
                   'properties':[{'name':'personalserver:evidence','value':item['evidence']}]}
        rec=known.get(name,item)
        if rec.get('license_expression'): component['licenses']=[{'expression':rec['license_expression']}]
        elif rec.get('declared_license'): component['licenses']=[{'license':{'name':rec['declared_license'][:1000]}}]
        components.append(component)
    native=[r for r in files if 'sha256' in r and ('.so' in Path(r['path']).name or Path(r['path']).suffix.lower() in ('.dll','.dylib','.pyd','.exe'))]
    for item in native:
        components.append({'type':'file','name':item['path'],'bom-ref':'file:'+item['path'],
                           'hashes':[{'alg':'SHA-256','content':item['sha256']}]})
    report={'frozen_files':len(files),'native_file_candidates':len(native),'python_components':len(found),
            'unlocked_components':unknown,'version_mismatches':mismatch,'unexpected_components':unexpected,'additional_component_review':extra_records,
            'runtime_not_confirmed':[r['name'] for r in baseline if r['scope']=='runtime' and r['name'] not in found],
            'limitations':'Pre-archive frozen payload; native file hashes do not identify all upstream component versions or licenses. Analysis may overcount; absence is not proof of noninclusion.'}
    for name,data in [('frozen-files.json',files),('frozen-reconciliation.json',report),
        ('frozen-sbom.cdx.json',{'bomFormat':'CycloneDX','specVersion':'1.6','version':1,'components':components})]:
        (out/name).write_text(json.dumps(data,indent=2),encoding='utf-8')
    print('Frozen inventory:',len(files),'entries,',len(found),'Python components,',len(unknown),'outside locks')
    (out/'frozen-extra-audit.txt').write_text(''.join(f'{r["name"]}=={r["version"]}\n' for r in extra_records),encoding='utf-8')
    if mismatch: raise ValueError('Frozen component version mismatch')
    if unexpected: raise ValueError('Unexpected frozen component or version; review provenance before accepting')
    return report
