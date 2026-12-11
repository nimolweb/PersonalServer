"""Offline real-engine integration test with a harmless synthetic signature."""
import tempfile
import subprocess
from pathlib import Path
from unittest.mock import patch
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import malware

def main():
    exe=malware.executable()
    if not exe: raise RuntimeError('ClamAV required for real-engine test')
    marker=b'PersonalServerSyntheticMarker2026OnlyForTesting'
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        signature=root/'test.ndb'
        signature.write_text('PersonalServer.TestMarker:0:*:'+marker.hex()+'\n',encoding='ascii')
        clean=root/'clean.txt';clean.write_text('ordinary text document')
        flagged=root/'flagged.txt';flagged.write_bytes(marker)
        run=subprocess.run
        def local_database(args,**kwargs):
            # Test-only fixture. Production never accepts a caller-supplied database.
            assert '--fail-if-cvd-older-than=7' in args
            options=[x for x in args[1:-1] if x!='--fail-if-cvd-older-than=7']
            return run([args[0],'--database='+str(signature),*options,args[-1]],**kwargs)
        with patch('malware.subprocess.run',side_effect=local_database):
            assert malware.scan(clean,True)=='clean'
            assert malware.scan(flagged,True)=='infected'
            signature.unlink()
            assert malware.scan(clean,True)=='unavailable'
        print('Real ClamAV engine: clean, synthetic detection, unavailable verdicts passed.')

if __name__=='__main__': main()
