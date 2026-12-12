# Personal Server v1.0.0 — Build 9 RC1 (unpublished)

## Verified baseline
Commit 4fc333dc5b708104af310d5ac85efa15c635ccef passed the CI matrix (80 Windows tests; 78 Linux/macOS tests and two platform-specific skips), real source GUI smoke tests on Windows and both macOS architectures, source and frozen GUI checks on Linux, real offline ClamAV engine checks, and six-package SHA-256 verification. See runs 48779653113, 48779653098 and 48779653106. These results apply only to the baseline commit.

## RC1 local security review
- Separate desktop listener on an OS-assigned IPv4 loopback port; never route it through Cloudflare or share the capability URL.
- Random 256-bit per-launch path, exact Host and Origin, required custom header on POST, bounded JSON and explicit method allowlist. No injected privileged bridge or production test handlers. Deny proxy headers and cross-origin Fetch Metadata when provided. No permissive CORS or unsafe-eval.
- Deny framing, referrer disclosure and storage caching. Generic errors avoid leaking paths/credentials. Server-level body/header/connection limits supplement Flask limits. Public request body and login limits are bounded.
- Trusted local OS account, installed executable and bundled assets remain in the trust boundary. This is not isolation from same-account malware, administrators or local raw socket clients who possess the capability. Do not share the URL, add untrusted desktop assets or expose its port. No independently certified penetration test.
- Optional ClamAV scans new uploads when enabled. Missing/stale scanner or a detection rejects the upload. Real engine test uses a synthetic offline signature, not live production signatures. Older files are not rescanned. Files are downloaded as attachments, not executed or extracted by the server.

## RC1 certification checklist (not yet asserted)
Require successful CI, native verification and native packaging jobs at the exact RC1 commit, including the newly required frozen GUI smoke tests for Windows and both macOS architectures. Independently verify all six matching packages and aggregate hashes. Do not use artifacts from different commits as one set.

## Before production or publication
- Perform normal-user installation/uninstallation, visual/accessibility inspection, native backup/restore dialog tests and upgrade tests on real target machines. Headless/runner GUI smoke tests do not substitute for these.
- Conduct independent threat-model/ASVS Level 2 review and penetration testing, including resource exhaustion and backup/filesystem isolation. Current test suite is not formal certification.
- Validate owner-configured ClamAV signature update/freshness and live Cloudflare Access/tunnel and SSH/SFTP only under separate authorization. Local Only remains default; Quick Tunnel is for testing.
- Obtain trusted Windows signing and Apple Developer signing/notarization credentials; sign and verify actual installers, then regenerate hashes. Unsigned development installers are not production releases.
- Review dependencies, licenses and pinned build inputs/SBOM before production.
- Keep all user data/secrets out of GitHub. Do not merge into main, publish, create a release or deploy until explicitly authorized.
