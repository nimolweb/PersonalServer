"""Build native development artifacts; no publication or network tunnel."""
import argparse
import hashlib
import os
import platform
import shutil
import subprocess
import sys
import gzip
import tarfile
from zipfile import ZipFile,ZipInfo,ZIP_DEFLATED
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'artifacts'
VERSION='1.0.0'

def run(*args): subprocess.run([str(a) for a in args],cwd=ROOT,check=True)

def portable_zip(folder,output):
    with ZipFile(output,'w',ZIP_DEFLATED,compresslevel=9) as z:
        for p in sorted(folder.rglob('*')):
            if p.is_symlink(): raise ValueError('Unexpected portable Windows symlink')
            if not p.is_file(): continue
            info=ZipInfo(p.relative_to(folder).as_posix(),(1980,1,1,0,0,0))
            info.create_system=3;info.external_attr=0o100644<<16
            z.writestr(info,p.read_bytes(),compress_type=ZIP_DEFLATED,compresslevel=9)

def linux_tar(folder,output):
    with output.open('wb') as raw, gzip.GzipFile(filename='',fileobj=raw,mode='wb',mtime=0) as gz, tarfile.open(fileobj=gz,mode='w|') as tar:
        def normalize(info):
            info.mtime=0;info.uid=info.gid=0;info.uname=info.gname=''
            return info
        tar.add(folder,arcname='PersonalServer',recursive=True,filter=normalize)

def build():
    system=platform.system(); arch=platform.machine().lower()
    if system=='Windows' and arch not in ('amd64','x86_64'): raise SystemExit('Unsupported Windows architecture')
    if system=='Linux' and arch!='x86_64': raise SystemExit('Unsupported Linux architecture')
    if system=='Darwin' and arch not in ('arm64','x86_64'): raise SystemExit('Unsupported macOS architecture')
    from runtime_gate import verify
    verify()
    OUT.mkdir(exist_ok=True)
    cmd=[sys.executable,'-m','PyInstaller','--noconfirm','--clean','--onedir','--name','PersonalServer', '--add-data',f'desktop{os.pathsep}desktop','--add-data',f'web{os.pathsep}web','--hidden-import','waitress','--hidden-import','pyotp','--hidden-import','flask','--hidden-import','cryptography','--hidden-import','webview']
    if system in ('Darwin','Windows'): cmd.append('--windowed')
    if system=='Linux': cmd.extend(['--hidden-import','webview.platforms.gtk'])
    env=None
    if system=='Windows':
        from windows_policy import clean_path,remove_local_ucrt
        java_homes=[v for k,v in os.environ.items() if k.upper().startswith(('JAVA_HOME','JDK_HOME','JRE_HOME'))]
        env=os.environ.copy()
        env['PATH']=clean_path(env.get('PATH',''),java_homes)
        subprocess.run([*map(str,cmd),'manager.py'],cwd=ROOT,env=env,check=True)
        removed=remove_local_ucrt(ROOT/'dist'/'PersonalServer')
        print('App-local system UCRT/API-set copies removed:',len(removed),flush=True)
    else:
        run(*cmd,'manager.py')
    executable=(ROOT/'dist'/'PersonalServer.app'/'Contents'/'MacOS'/'PersonalServer' if system=='Darwin' else ROOT/'dist'/'PersonalServer'/('PersonalServer.exe' if system=='Windows' else 'PersonalServer'))
    subprocess.run([str(executable),'--self-test'],cwd=ROOT,env=env,check=True,timeout=150)
    if system=='Linux':
        subprocess.run(['xvfb-run','-a','dbus-run-session','--',str(executable),'--gui-test'],cwd=ROOT,check=True,timeout=150)
    else:
        subprocess.run([str(executable),'--gui-test'],cwd=ROOT,env=env,check=True,timeout=150)
    if (ROOT/'supply-chain'/'licenses.json').is_file():
        from frozen_inventory import reconcile
        payload=ROOT/'dist'/('PersonalServer.app' if system=='Darwin' else 'PersonalServer')
        analysis=ROOT/'build'/'PersonalServer'/'Analysis-00.toc'
        reconcile(payload,ROOT/'supply-chain',analysis)
        from native_evidence import collect
        report=collect(payload,ROOT/'supply-chain',analysis)
        if system=='Windows':
            from windows_policy import verify_provenance
            verify_provenance(report,java_homes)
    prefix=f'PersonalServer-v{VERSION}'
    if system=='Windows':
        folder=ROOT/'dist'/'PersonalServer'
        portable_zip(folder,OUT/(prefix+'-Windows-x64-Portable.zip'))
        candidates=[shutil.which('ISCC.exe'), str(Path(os.environ.get('ProgramFiles(x86)',r'C:\Program Files (x86)'))/'Inno Setup 6'/'ISCC.exe')]
        iscc=next((p for p in candidates if p and Path(p).is_file()),None)
        if not iscc: raise SystemExit('Inno Setup 6 is required')
        run(iscc,'packaging/PersonalServer.iss')
    elif system=='Darwin':
        dmg=OUT/(prefix+f'-macOS-{ "ARM64" if arch=="arm64" else "x64"}.dmg')
        run('hdiutil','create','-ov','-volname','Personal Server','-srcfolder',ROOT/'dist'/'PersonalServer.app','-format','UDZO',dmg)
    elif system=='Linux':
        linux_tar(ROOT/'dist'/'PersonalServer',OUT/(prefix+'-Linux-x64.tar.gz'))
    else: raise SystemExit('Unsupported OS')
    checksums()

def checksums():
    entries=[]
    for p in sorted(OUT.iterdir()):
        if p.is_file() and p.name!='SHA256SUMS.txt':
            with p.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
            entries.append(f'{digest}  {p.name}')
    (OUT/'SHA256SUMS.txt').write_text('\n'.join(entries)+'\n',encoding='utf-8')

if __name__=='__main__': build()
