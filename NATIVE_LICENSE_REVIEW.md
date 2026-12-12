# Native dependency and distribution review — unpublished

Baseline b43651f9554b07e014fa556729345db179478a43. Original RC1 and hash-enforced candidate remain immutable ancestors. This review is not legal clearance.

## Confirmed from baseline evidence
Windows portable payload matched all 164 frozen inventory entries and Linux tar payload matched all 12,218 entries (path, size, SHA-256 or symlink target). macOS DMGs still need an independently mounted payload comparison; the pre-archive inventory and whole-file checksum are different checks. Windows installer payload needs installed-file comparison on a normal Windows account. Native candidate counts based on filename do not include every extensionless executable.

Linux frozen inventory names include bcrypt/_bcrypt.abi3.so, gi/_gi and _gi_cairo, zope/interface/_zope_interface_coptimizations and zstandard extension modules. These are additional native Python component candidates not represented in the previous Python component list. Ubuntu runner inventory reports python3-bcrypt 3.2.2-1build1, python3-gi and python3-gi-cairo 3.48.2-1, python3-zope.interface 6.1-1build1 and python3-zstandard 0.22.0-1build1. These are candidate matches, not yet proof of exact origin. The new native-provenance collector correlates binaries with PyInstaller source paths, installed distribution RECORD paths, exact dpkg ownership/version and available Debian copyright files. It records transformed binaries as such and leaves unattributed items open. The native evidence is separate from the final package.

## Required native distribution review
- Windows: CPython and bundled extensions, VC/UCRT redistributable DLLs, WebView2 SDK loader and managed assemblies, pythonnet/CLR loader, pywin32 and OpenSSL. Capture exact versions and notices; Microsoft redistributable terms and entitlement require separate review. Inno Setup is a build tool; inspect the generated installer stub and applicable license terms.
- macOS ARM64 and Intel: CPython, PyObjC bridge modules, OpenSSL dylibs and static cryptography OpenSSL, PyInstaller bootloader and any linked dependencies. System AppKit/WebKit are distinct from bundled code. Confirm actual linked libraries and version-specific notices.
- Linux: GTK/GIO/GLib and graphics libraries, Python GI and other native Python modules, OpenSSL/GnuTLS, SQLite, GNU readline and other GPL/LGPL or mixed-license libraries. Obtain the exact distro copyright, source package/version and corresponding source/relinking obligations where applicable. Distinguish OS-provided dependencies from bundled ones; verify nonbinary resource notices as well. A dpkg match is not license clearance.
- All: record exact CPython and cryptography OpenSSL versions, check wheel-vendored static code and PyInstaller bootloader exception, include applicable third-party notices/source obligations in final distributions. Do not automatically license the application or claim clearance from a vulnerability scan.

Official references:
https://pyinstaller.org/en/stable/license.html
https://docs.python.org/3.12/license.html
https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files
https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution
https://openssl-library.org/source/license/index.html

## proxy-tools compatibility evaluation
PyPI proxy-tools 0.1.0 declares MIT while upstream LICENSE.txt contains BSD-style terms. Exact-release evidence is still incomplete. Upstream pywebview issue #1851 was closed November 10, 2026 via PR #1872, which replaces proxy-tools with module-level __getattr__ and a lazy screens wrapper. At this review the current published pywebview release is 6.2.1, still dependent on proxy-tools. References: https://github.com/r0x0r/pywebview/issues/1851 ; https://github.com/r0x0r/pywebview/pull/1872 ; https://pypi.org/project/pywebview/ ; https://pypi.org/project/proxy_tools/0.1.0/ ; https://github.com/jtushman/proxy_tools/blob/master/LICENSE.txt .

Recommended: use the next stable upstream release that contains the removal; verify exact wheel metadata, license and hashes, update only relevant locks and regenerate anchored hash sets after review. Re-run CI, actual source and frozen GUI checks, native dialogs, settings, Owner MFA, backup/restore and six-package integrity verification. Confirm proxy-tools absent from the frozen inventory. An upstream merged commit is not a stable release or tested application replacement; do not silently patch installed third-party files, substitute an unreviewed shim, or pretend the existing binary is cleared. No contact or changes to external repos were made.

## Release gate
Native provenance automation is evidence collection, not final redistribution permission. Retain the reports and notices, resolve every unattributed or mixed-license component, get distribution signoff and test signed packages. The project distribution license remains an owner decision. No publishing or deploying.

See NATIVE_SECURITY_REVIEW.md for the December 12 advisory findings and controlled system-UCRT packaging experiment. The original 21e81e3 six-package set remains verified and unchanged. New builds must pass their own native tests and provenance checks.
