# Personal Server — v1.0.0 development foundation

Not a production release. Local-only, not security certified. Do not connect any tunnel or expose this development server to the internet. The project is intended exclusively for nimolweb/PersonalServer on development/v1.0.0. The original runserver.py was used as a reference, not executed.

## Windows source setup

Install Python 3.12 and Microsoft WebView2 Runtime if missing. Extract the archive, then run `scripts\setup.bat` and `scripts\start.bat`. The desktop window allows local Owner enrollment (14-character minimum password and TOTP authenticator key), start/stop and open website. Close the window to stop the server. Use a new private local data folder; do not run as administrator.

## macOS/Linux source setup

Install Python 3.12, venv, and the native webview dependencies required by pywebview (see https://pywebview.flowrl.com/guide/installation.html). Run `sh scripts/setup.sh`, then `sh scripts/start.sh`. Native GUI compatibility is unverified.

## CLI alternative

With the virtual environment active, run `python runserver.py --create-user Owner`, enroll the key in your authenticator, then `python runserver.py`. Other local accounts can be created by the trusted OS account using `--create-user Member` etc. This is local provisioning, not remote registration or an invitation system. Stop the CLI with Ctrl+C. Data is in the platform-specific user data directory returned by platformdirs. This folder and the operating system account are part of the trust boundary. Do not share that OS account with untrusted people.

## Implemented in this foundation

Four Python modules; SQLite parameterized queries; Argon2id passwords; TOTP enforcement for Owner/Admin and TOTP replay prevention; server-side hashed session tokens with expiration; role checks; CSRF/Origin checks; strict host and local-only checks; private files with conservative PNG/JPEG/PDF signature allowlist, 10 MiB limit and 250 MiB metadata quota; attachment downloads; simple authenticated visitor presence; desktop HTML/CSS/JS; CLI and GUI source launchers; draft test workflow. File signature checking is only a basic filter, not malware scanning. The desktop bridge is a draft and requires navigation/renderer security review. Local HTTP cookies are not suitable for public HTTPS.

## Not implemented / not verified

Cloudflare modes, domain and Access JWT verification, SSH/SFTP, invites and account recovery, custom roles, user-management UI, sharing/public files, large/resumable uploads, full original media compatibility, encrypted backup, installers, portable binary, signed releases, Inter/Lucide local assets, OS-native dependency setup, system tray/startup and full security assessment. No public deployment is permitted. Dependency ranges are provisional, not an audited lockfile. Audit logs are basic; MFA secrets are protected only by local file permissions, not an OS credential vault. The global login rate limit is a local-only placeholder, susceptible to denial of service. Desktop and HTTP integration must be validated before use. No actual GitHub writes were made by the build environment.

Run tests using `python -m pip install pytest` and `python -m pytest -q`. Flask integration tests skip if Flask is not installed. A green result with skipped tests is not production verification. GitHub CI configuration is provided but has not run.

## Continuation development build (local only)

New: local CLI account listing, suspension/reactivation, all-session revocation, schema version rejection, safer file creation and offline encrypted backup and restore. MFA enrollment consumes its accepted time step; wait for the next authenticator code before first login. Added MFA tests (requires pyotp) and native packaging recipes. The backup is a fifth main module to isolate sensitive export/restore code. No internet exposure is supported in this development build.

Run the following with the same trusted OS account and virtual environment used by the server:

```
python runserver.py --list-users
python runserver.py --suspend-user member
python runserver.py --enable-user member
python runserver.py --revoke-user member
```

These are local OS-operator commands, not website administrator APIs. Owner suspension is forbidden. To make an offline encrypted backup, stop **all** Personal Server processes and ensure no other user/process modifies the data directory during export or restore. Choose a strong unique backup password, keep it separately, and do not store it in a shell command. Use explicit paths (replace examples with actual directories):

```
python backup.py export /path/to/private-data /path/to/backup.psb
python backup.py restore /path/to/backup.psb /path/to/new-data
python runserver.py --data-dir /path/to/new-data
```

Restore requires a new directory with an existing parent, validates database integrity and file inventory, and invalidates restored login sessions. Existing data is not overwritten. Backup covers SQLite and registered uploads; it does not include OS credential stores or future tunnel credentials. This implementation uses Fernet authenticated encryption and scrypt password derivation, and is bounded to small installations (300 MiB plaintext archive). It holds the encrypted archive in memory; not suitable for large collections. Keep a separate offline backup and test recovery. MFA enrollment seeds in SQLite are not individually encrypted. Audit log protection depends on OS file permissions. The current file content checks do not constitute antivirus or full format validation.

## Development CI and packaging

`.github/workflows/ci.yml` checks backend dependencies, runs tests and attempts dependency/security analysis. `.github/workflows/build.yml` is a draft native build matrix for Windows x64, macOS ARM64 and Intel, and Linux x64. It installs dependencies, runs tests, builds with PyInstaller, runs a frozen import/HTTP smoke test (not a GUI launch test), generates checksums, and uploads temporary Actions artifacts. It has no release or deploy step. Runner labels, packaging dependencies, installer execution, OS compatibility and signing/notarization remain unverified. Action version tags and dependency ranges are provisional; immutable pinning and a reviewed lockfile are still needed. Inno Setup and required platform webviews must be available. Linux requires native GTK/WebKit libraries. No installer binary is included in this source archive.

For developers with the appropriate native dependencies installed, `python -m pip install -r requirements.txt pytest pyinstaller` then `python -m pytest -q` and `python packaging/build.py`. Source archive: `python packaging/source.py`.

## Verification and remaining blockers

Local execution: 14 tests passed; two test modules were skipped because Flask and pyotp were unavailable. Waitress, pywebview and PyInstaller are also unavailable. No dependency vulnerability scan, native packaging, GUI test or HTTP integration test was completed locally. The GitHub integration still returns HTTP 403 when creating the development branch. No branch or repository write occurred. Do not deploy this build. Remaining features include Cloudflare tunnel modes and signed Access JWT validation, optional SSH/SFTP setup, recovery and invitation flows, custom roles, public/shared file permissions, additional validated media formats, chunked uploads, full visitor tracking compatibility, desktop security review and expanded GUI, full backup integration, secure credential storage, release packaging and OWASP ASVS verification.

## Development Build 3

New local-only changes: trusted OS account password recovery (`python runserver.py --reset-user USERNAME`), mandatory fresh MFA enrollment for privileged or already-MFA accounts on recovery, atomic session revocation, desktop account list and suspension/reactivation/revocation controls, narrower Python bridge attributes, offline domain configuration preview and an independent RS256 Access JWT validator against trusted supplied JWKS. See CONNECTIVITY.md. The recovery command is an OS-operator function, not a remote self-service recovery or recovery-code flow. Desktop UI execution is still unverified. No remote network call is made by the preview or verifier. The verifier is not wired into public request middleware, does not fetch or refresh keys, and must not be interpreted as production Cloudflare support. SSH remains disabled and documented only. No live tunnel is supported. The existing Flask local-only gate remains unchanged.

Local test results for Build 3: 38 passed, 2 skipped modules (Flask and pyotp missing); Python compilation and JavaScript syntax checks passed. No dependency vulnerability audit, HTTP integration, real MFA enrollment, native GUI or installer verification completed. CI remains blocked by GitHub integration HTTP 403. The new sixth Python module isolates connectivity validation; no framework changes. The development archive contains source only. Do not use it for public production.


## Development build 4

The GitHub development branch imports the exact build 3 snapshot before these changes. The cryptography floor was raised after CI identified vulnerable versions; do not use older build 3 binaries. The macOS ARM64 runner is now macos-15. Runtime dependency audits gate native builds. The desktop supports local non-privileged account creation. An opt-in AccessGate application factory path verifies signed assertions per request, binds sessions to the Access subject and uses secure cookies; the shipped CLI and desktop still start only the local mode. No public tunnel launch, DNS changes, SSH service changes, production security certification or release publication is included. CI tests use offline signing keys.

## Development Build 5 changes

The desktop adds explicit Quick/Named Tunnel start controls, loopback binding, fixed child arguments, protected token-file configuration, safe shutdown, HTTPS cookies, and dynamic Quick Tunnel host enforcement. Named mode requires Access validation. Tunnel process status is not remote verification. Actual live tunnel operation, reconnect behavior, Windows token ACL configuration and graphical integration require independent testing. Do not expose production traffic yet. The SSH/SFTP panel detects installed clients; it does not configure or enable an OS server.

Build 5 also adds database schema 2 (migrates existing schema 1), local custom role creation with a bounded read/upload/share permission set, revocation of affected sessions, private named-recipient file sharing and revocation, and desktop storage usage. Custom roles cannot grant global reading, audit access, Owner privileges or OS access. Backups support schema 1 and 2. Public files, larger uploads, deletion and GUI backup/restore are not implemented in this change.

The development packaging workflow now requires all six expected packages and independently rehashes each against the corresponding build manifest. Missing, duplicate, or altered artifacts fail the aggregate verification job. It produces a combined checksum artifact only, not a public release.

## Build 6 changes

Desktop backup/export and restore use native file dialogs; stop every other desktop/CLI server first. Restore creates a new randomly named directory and selects it for the current desktop session; use `manager.py --data-dir PATH` (or the packaged executable with the same argument) to reopen it. The previous directory is preserved. Backups omit sessions and Cloudflare tokens. SSH guidance generates configuration only. The optional tunnel restart supervisor is bounded to three retries in the current explicitly approved session. No remote status is inferred from a running process. File deletion revokes all sharing and removes the local file, with inaccessible orphans reported if cleanup fails; quota counts orphan bytes. The expanded media/archive allowlist uses container signatures only; it is not malware detection. Direct uploads remain limited to 10 MiB; see the resumable upload section below for larger files. The total logical storage quota is 250 MiB. Configurable limits remain pending. Do not expose production traffic without independent verification.

Build 6 private storage adds schema 3 and authenticated resumable uploads up to 64 MiB, using 1 MiB chunks, a SHA-256 fingerprint and quota reservation. Resume by reselecting the identical file. Unfinished chunks are scoped to their owner, expire after 24 hours and are excluded from backups. Cancellation and expiry release reservations. SQLite retains freed pages for reuse; physical database size may exceed logical storage usage. No archive extraction, malware scanning, configurable quota, or public file publishing is implemented. Backups remain limited to 300 MiB plaintext and require all other server processes to be stopped.

Additional offline tests cover bounded reconnects, stopping pending retries, origin loss, desktop backup/restore dialogs, and excluding unfinished upload chunks from backups. Native dialog rendering and live cloud behavior remain unverified.

## Development Build 7

The desktop and CLI now acquire an OS advisory lease for the selected private data directory. Close the other desktop instance before running a CLI account command or backup export. Locks are released by the OS on process exit, and the lock file is intentionally retained. Direct library calls and older builds do not honor the lease; do not mix versions against the same directory. Desktop restore takes a lease on the new directory before switching. Schema 4 adds validated local preferences: port, system/light/dark appearance and a logical quota of 16–250 MiB. Settings are applied while stopped; public approvals and tunnel credentials are never saved there. The desktop can enroll Administrators using an MFA key valid for five minutes. Full recovery codes, invitation flow, native UI testing and Windows ACL hardening remain pending.

## Development Build 8

Schema 5 adds one-time MFA recovery codes and expiring username-bound invitations. Generate eight recovery codes in the trusted desktop using the account password and a fresh authenticator code. A code substitutes only for TOTP, never the password; redemption atomically consumes the code and revokes older sessions. Rotation and local account reset invalidate older codes. For first enrollment, wait for a new authenticator time step before generating recovery codes. Invites are generated by the local operator, expire in 1–72 hours and grant only non-privileged roles. The recipient selects a password in the web invitation form. Codes are displayed once, hashed in SQLite, never put in a URL, and must be transferred privately. Backup and restore discard both recovery codes and invitations to avoid reviving consumed credentials. Reissue after restore.

Windows data protection now uses the native security API through a Windows-only pywin32 dependency. On supported local NTFS storage, the dedicated directory and its known existing files receive a protected DACL limited to the current Windows account and SYSTEM; new files inherit it. Unexpected files, reparse points, hardlinks and unsuitable owners are refused before ACL changes. Choose a dedicated folder, not an existing unrelated directory. Backup plaintext staging and encrypted output are protected; named tunnel token ACLs are verified. This does not protect against administrators, SYSTEM, malware running as the same account, or physical access. Full disk encryption is separate.

Owner setup now requires password confirmation. Restoring a backup clears displayed enrollment keys, recovery codes and invitation codes. Windows explicitly protects newly initialized storage and database paths before use, accounting for Python's Windows-specific mode=0700 directory behavior.

## Development Build 9

Optional local ClamAV scanning is available in desktop Storage settings while stopped. Install a supported official clamscan executable on the trusted OS account's PATH and maintain signatures with freshclam. No file is sent to a cloud scanner. Required mode scans new direct and completed resumable uploads before database publication, rejects detections (422) and scanner failures/timeouts (503), including old signature databases. Scanner presence is not proof of readiness; use local tests and monitor updates. Existing files are not automatically rescanned. Scanning is defense in depth, not a guarantee against malware. It can delay uploads and serializes writes during scanning; 90-second timeout and bounded scan sizes apply. The Linux build now exercises a real WebView on Xvfb for source and frozen executable: initial setup visibility, bridge scope, CSS loading, persisted preferences and safe stopped state. This is not full interactive native installation certification.

The separate native verification workflow exercises the actual ClamAV executable with an offline, harmless local signature and tests native source WebView startup on Windows and both macOS architectures. The graphical test also checks real Owner enrollment and localhost start/health/stop. These checks do not establish production signature freshness or native installer signing. Actual scanner signature updates, normal-user installation and full manual UI review are still required.

The graphical startup now uses pywebview's separate loopback-only desktop asset server, rather than relying on platform-specific file URL loading. File URLs and downloads are disabled. Linux headless tests run with a private D-Bus session and software rendering; production OS sandbox settings are unchanged. The dedicated desktop origin must never be published or configured as a tunnel target.

Native tests use direct WebView script execution and a test-only reporting bridge. The production CSP remains strict: no unsafe-eval or unsafe-inline was added. The graphical test executes actual setup controls, not just imported backend functions.

The production pywebview window now has no privileged injected JS API. A separate Waitress listener binds to an OS-assigned loopback port and serves only bundled desktop assets and an explicit method allowlist under a per-launch 256-bit capability path. It verifies exact Host and Origin, a custom request header and bounded JSON bodies; no public routes, database files or test methods are served. The URL must not be shared or routed through Cloudflare. WebKit CSP no longer needs evaluation-based bridge calls. The graphical test uses the same UI and private transport, with a test-only script and handlers that are absent from production. The OS account remains trusted; this is not a defense against same-account malware.

## Build 9 release candidate 1 (development only)

The desktop transport now rejects proxy/Cloudflare headers, cross-origin Fetch Metadata and unexpected query parameters. It also applies a 64 KiB body cap, 16 KiB header cap and a connection limit at the Waitress listener. The public origin has a transport-level cap matching the application's upload limit, and login requests are capped at 4 KiB. These bounds reduce resource abuse but do not replace network-level rate limiting. Error responses avoid logging capability URLs or request secrets. The native packaging job now tests actual frozen GUI startup/setup/start/stop on every supported platform before producing its installers. The source archive is explicitly labeled RC1, with all new native packages identified by the same build commit. No release is published.
