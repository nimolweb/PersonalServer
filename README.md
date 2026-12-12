# Personal Server v1.0.0 — unpublished pre-release

A lightweight self-hosted file and presence server with a native pywebview desktop manager, Python 3.14.11 on Windows/macOS and security-patched Ubuntu Python 3.12 on Linux, Flask, Waitress, SQLite and bundled HTML/CSS/JavaScript. No Electron, Rust, Node.js or Docker runtime. The verified RC1 baseline is commit 56d0f7f292524535c1e269f4dcbfa6ae51a4d638. This successor requires fresh verification; no public release is authorized.

## Start locally

Use a dedicated, private local data directory and an ordinary trusted OS account. Do not run as administrator. On Windows, install Microsoft WebView2 Runtime if absent. On Linux install GTK 3, WebKitGTK 4.1 and Python GI/venv through the supported OS package manager; on macOS use the native WebKit backend. Use the tested Python 3.14.11 on Windows/macOS or Ubuntu's security-patched system Python 3.12 for Linux. Intel macOS source setup also requires a reviewed static OpenSSL 3.5 LTS build of cryptography; see PATCHED_RUNTIME_PROMOTION.md. The native packages include the selected interpreter.

- Windows: extract the source ZIP, run scripts/setup.bat then scripts/start.bat.
- macOS/Linux: run sh scripts/setup.sh then sh scripts/start.sh (Linux requires GI available to its venv; use the system Python with --system-site-packages if necessary).
- Native packages: use the matching platform and architecture. These development packages are not distribution-signed; do not bypass platform protections. See ACCEPTANCE.md for test procedures.
- First launch: create Owner using a unique password of at least 14 characters, confirm it and enroll TOTP. Wait for the next authenticator time step before first login or generating recovery codes.
- Start in Local Only mode, open the website, sign in, and Stop when finished. Closing the desktop stops its server. Never expose the private desktop control origin.

## Current functionality

- Argon2id passwords, server-revocable sessions, TOTP for Owner/Administrator, one-use recovery codes, invitation-only accounts, predefined and bounded custom roles.
- Private files, owner-scoped sharing/revocation, deletion, images/audio/video/PDF/ZIP attachments, direct 10 MiB uploads or resumable 64 MiB uploads (1 MiB chunks). Logical quota 16–250 MiB; disk usage may exceed quota due to SQLite/staging. Pending uploads expire after 24 hours and prune on upload activity.
- Offline encrypted backup and restore into a new directory; sessions, invitations, recovery codes, incomplete uploads and tunnel tokens are excluded. Store backup passwords separately.
- Persistent port, appearance and quota; per-data-directory advisory lock; Windows dedicated-directory ACL enforcement.
- Optional local ClamAV scanning in Storage settings. Install and maintain the official scanner/signatures separately. Required mode fails closed for new uploads; existing files are not rescanned. Signatures and scanners are not a guarantee of safety.
- Quick and Named Tunnel process management and custom domain/Access validation are implemented, but live connectivity is not verified or authorized for production. SSH/SFTP is manual configuration guidance, not an OS service manager. See CONNECTIVITY.md.

## Local operator CLI

Activate the source virtual environment. Close other Personal Server instances first. Run python runserver.py --help for exact options. Examples: python runserver.py --create-user Owner; python runserver.py --list-users; python runserver.py --reset-user USERNAME; python runserver.py --data-dir /path/to/private-data. Use Ctrl+C to stop. Do not run old versions concurrently on the same directory.

Offline backup: python backup.py export /path/to/private-data /path/to/backup.psb; restore: python backup.py restore /path/to/backup.psb /path/to/new-data. Use a new destination and keep the original. Reopen via manager.py --data-dir PATH. The encrypted archive is memory-bounded to 300 MiB plaintext; test restore periodically.

## Development and verification

For a controlled build, install the hash-verified bootstrap, generate and verify hash locks with python packaging/hash_inputs.py hash-evidence --verify, then install with python -m pip install --require-hashes -r hash-evidence/requirements.hash.txt -r hash-evidence/requirements-tools.hash.txt. Use --only-binary cryptography on wheel targets; on Intel use --no-binary cryptography with the static OpenSSL configuration. Source setup scripts use version pins and are not the certified hash-enforced build procedure. Run python -m pytest -q. Build native packages on the matching OS with python packaging/build.py; build the deterministic source archive with python packaging/source.py. CI requires source and frozen GUI smoke tests and an aggregate six-package checksum gate. Supply-chain reports are separate artifacts, not mixed with installers.

Read SUPPLY_CHAIN.md for pinning, SBOM and licenses; NATIVE_LICENSE_REVIEW.md for native provenance and replacement review; SECURITY_STATUS.md for trust boundaries; RELEASE_CANDIDATE.md for baseline evidence; ACCEPTANCE.md for manual test cases; SIGNING.md for the signing plan. No credentials are supplied. Keep main untouched; never publish or deploy without separate permission.

Windows development packages target supported, patched Windows 10/11 or compatible Server 2016+ systems, using the OS Universal CRT. See NATIVE_SECURITY_REVIEW.md for outstanding native runtime security updates and redistribution requirements.
