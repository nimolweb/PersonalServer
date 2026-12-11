import os
import pytest
from database import Database
from privatefs import protect_root,windows_private

@pytest.mark.skipif(os.name!='nt',reason='Windows native ACL checks')
def test_windows_private_directory_and_inheritance(tmp_path):
    import win32security as w
    import ntsecuritycon as n
    db=Database(tmp_path/'data')
    windows_private(db.root)
    windows_private(db.path)
    windows_private(db.files)
    item=db.files/('a'*48);item.write_bytes(b'private')
    windows_private(item)
    sd=w.GetNamedSecurityInfo(str(item),w.SE_FILE_OBJECT,w.DACL_SECURITY_INFORMATION)
    acl=sd.GetSecurityDescriptorDacl()
    acl.AddAccessAllowedAce(w.ACL_REVISION,n.FILE_GENERIC_READ,w.ConvertStringSidToSid('S-1-1-0'))
    w.SetNamedSecurityInfo(str(item),w.SE_FILE_OBJECT,w.DACL_SECURITY_INFORMATION,None,None,acl,None)
    with pytest.raises(ValueError): windows_private(item)
    protect_root(db.root)
    windows_private(item)

@pytest.mark.skipif(os.name!='nt',reason='Windows native ACL checks')
def test_refuse_unrelated_directory(tmp_path):
    (tmp_path/'unrelated.txt').write_text('keep')
    with pytest.raises(ValueError,match='dedicated'): Database(tmp_path)
    assert (tmp_path/'unrelated.txt').read_text()=='keep'
