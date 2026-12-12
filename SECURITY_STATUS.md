# Development Build 9: security boundaries and release gate

This is not a certified production release. Only the owner-approved local setup should start services. The application defaults to local-only and no public tunnel or SSH service is started by CI.

## Trust model
- The local operating-system account and bundled desktop page are trusted. Desktop operators have privileged local management capabilities. Website users do not inherit operating-system or desktop privileges.
- Treat all HTTP requests, upload filenames, credentials, forwarded headers and remote identities as untrusted. Session authentication, CSRF, host/origin checks, RBAC and object ownership are server-side.
- Quick Tunnel is a development-only public mode; Named Tunnel requires verified Cloudflare Access assertions. A process-running status is not evidence of a working domain or Access policy. Owner approval is required before exposing a service. Retry approval is limited to the running session.
- SSH/SFTP guidance is read-only; administrators configure OpenSSH and Cloudflare Access themselves. No firewall or service changes are automated.

## Storage and recovery
- Private files and SQLite data are outside public assets. Shares and uploads are scoped to users. The 250 MiB quota includes reservations and orphan file bytes. Actual disk overhead, SQLite staging and temporary backups can exceed the logical quota.
- Resumable uploads use 1 MiB chunks and a 64 MiB limit. Direct uploads use a 10 MiB limit. File signatures are a coarse validation measure, not antivirus or comprehensive file parsing. Files are served as downloads; archives are not extracted. Interrupted reservations expire after 24 hours; pruning occurs during upload requests.
- Backups are encrypted, exclude sessions, tunnel tokens and pending uploads, and must be created offline. Restore uses a new directory and does not overwrite the original. Reopen the restored directory with the desktop --data-dir option.
- Stop all instances (including CLI) before backup/restore. The supported desktop, CLI and backup-export entry points now use an OS advisory lock. Older versions and direct library calls must not be used concurrently. Windows native DACL protection and inherited-file verification have been implemented for dedicated data directories; verify on native Windows before production use. Local administrators, SYSTEM and same-account software remain trusted.

## Release blockers
- Verify all latest CI jobs, full dependency audit and native packaging checksum gate against one commit.
- Perform independent native graphical installation, WebView navigation/bridge review, backup dialog and recovery tests, and platform ACL checks.
- Verify real Cloudflare tunnel/Access policies and SSH/SFTP only when explicitly authorized. Mock tests do not verify live operation.
- Complete threat-model review and OWASP ASVS Level 2 assessment, including session and recovery edge cases, resource exhaustion and security hardening. Current scans are not a penetration test.
- Comprehensive media validation, actual ClamAV engine/signature integration verification and installer signing/notarization remain incomplete or unverified.
- No publication, merge to main, or deployment without separate authorization.

- Build 9 includes opt-in ClamAV enforcement for new uploads, offline mocked verdict tests, and a real Linux WebView smoke test gate. No live service or external file scanning is authorized. Native Windows/macOS GUI, complete threat assessment, and independent penetration testing remain release gates.

- Separate native verification exercises Windows/macOS source WebView and the actual Linux ClamAV engine using a harmless offline signature. Confirm results from the exact commit; a queued or unavailable GUI runner does not count as success. The production signature-update path and interactive native installation remain independent gates.

- The GUI smoke test now explicitly waits for the bundled page to load. Linux uses a D-Bus session and software rendering for headless testing. The desktop uses a distinct local-only asset origin; its privileged bridge must still undergo independent navigation review.

- Strict desktop CSP correctly blocked the evaluation-based test API on WebKit. Tests now use direct trusted script execution with disposable credentials and test-only reporting methods; production bridge and CSP are not relaxed.

- WebKit's injected bridge conflicted with strict CSP even when the test used direct script execution. The desktop now uses a separate capability-protected loopback control API, not js_api. Exact Host/Origin, unguessable per-launch path, method allowlist and JSON/CSRF checks are tested. This is a new trust-boundary implementation; verify all native tests and audit local port exposure before release.

## RC1 hardening
Transport limits, proxy and Fetch Metadata rejection, and sanitized desktop errors are implemented. See RELEASE_CANDIDATE.md for the exact baseline evidence and outstanding certification gates. New RC1 workflow results must be checked before declaring the candidate validated.
