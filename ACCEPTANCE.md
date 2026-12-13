# Manual acceptance plan (not yet executed)

Use disposable accounts/data and a normal OS account on Windows x64 (installer and portable), macOS ARM64 and Intel, Linux x64. Record exact candidate commit, SHA-256, OS/version/architecture, test date, evidence and Pass/Fail/Blocked per case. Never use real private data or live tunnels in this phase.

| ID | Test | Expected |
|---|---|---|
| A01 | Verify package checksum; install/launch using normal platform policy | Hash matches; application launches without elevation; unsigned policy blocks recorded, not bypassed |
| A02 | Owner setup, wrong password confirmation/code, valid MFA | Invalid inputs rejected; successful enrollment; Local Only default |
| A03 | Save port, theme and quota; restart; start/stop/close | Settings persist; loopback health works only while running; no public listener |
| A04 | Invite Member/Viewer; redeem, retry, revoke; recovery code with correct/incorrect password | Expiring single use; no escalation; password mandatory; previous sessions revoked |
| A05 | Two users upload, share, revoke, delete; interruption/resume; quota and invalid type | Private isolation and checks enforced; no orphan visible to web |
| A06 | Enable scanner with local approved signatures; benign sample, detection fixture, missing scanner | Clean accepted; required scan failures rejected; no external file transfer |
| A07 | Backup through native dialog, wrong password, restore new folder | Original preserved; restored account/files/settings; old ephemeral credentials invalid |
| A08 | Duplicate instance and OS filesystem access checks | Second instance blocked; another unprivileged OS user denied private data |
| A09 | Inspect layout, keyboard navigation, scaling, light/dark, native dialogs | No clipping, unusable controls, unintended external navigation or leaked capability URLs |
| A10 | Upgrade a backed-up disposable prior RC1 directory and uninstall | Data retained according to documented policy; no lingering process/listener; rollback using preserved backup |
| A11 | Inspect packaging signature and publisher | Correct trusted signature after authorized signing; unsigned builds not released |

Record all failures and retest the exact corrected candidate. Cloudflare/SSH live acceptance and independent security assessment are separate gates.

## Final local acceptance execution sheet

Test the exact verified candidate, not an older package with the same filename. Run A01–A11 separately for Windows installer, Windows portable, Apple Silicon DMG, Intel DMG and Linux TAR.GZ; source mode is an additional check. Before each run save the SHA-256 from the matching aggregate manifest; record OS version, CPU, account type and build commit. Do not override OS security warnings. If unsigned software is blocked, record A01 as Blocked and defer execution until authorized signing. Do not expose a tunnel or test real credentials.

Hash commands:
- Windows PowerShell: Get-FileHash -Algorithm SHA256 -LiteralPath PATH_TO_PACKAGE
- macOS: shasum -a 256 PATH_TO_PACKAGE
- Linux: sha256sum PATH_TO_PACKAGE

Use a fresh dedicated disposable data directory. Back up disposable RC1 data before any upgrade; never reuse real data. Verify localhost only and stop the application at the end. For the Windows installer compare installed application file hashes to the corresponding frozen-file manifest (ignore installer-generated uninstall metadata only when documented); for macOS compare mounted app file hashes/symlinks to the same-commit manifest. For portable Windows and Linux archive payloads compare all entries without executing them. Record any discrepancy.

For each test record: platform/package, case ID, tester, date, candidate commit and package SHA-256, actual result, Pass/Fail/Blocked/Not run, evidence path and issue ID. Remove test secrets from screenshots and reports. All cases start Not run. Automated smoke tests do not satisfy these manual cases. Sign-off requires all applicable cases to pass, resolved distribution and security gates, and explicit release authorization.

## Phase 5.5 — Automated acceptance without physical devices

Physical-device testing A01–A11 is explicitly deferred, not marked passed. The existing verified candidate and main remain unchanged. Development runner acceptance is an additional gate, not a distribution/signing approval.

The development package workflow now checks the actual final package SHA-256 before exercising it. On Windows the portable ZIP is extracted and the Inno installer is installed per-user into a disposable directory, the installed binaries run their self-test and native GUI smoke test, and the installer is uninstalled. On both macOS architectures the DMG is mounted read-only, the app copied to a disposable directory, the DMG detached, and the copied binary run through both smoke tests. Linux extracts the TAR.GZ with safe archive filtering and runs the packaged GTK GUI under Xvfb. No Gatekeeper or system security settings are bypassed. These are test-mode launches of the installed binary, not a manual Finder/Explorer launch or signing check.

On each runner a separate real headless Chromium test, driven by the runner-provided ChromeDriver using W3C WebDriver, serves the checked-out application on loopback only. It exercises Owner MFA enrollment, invalid credentials, Member and Viewer authorization, guest/CSRF rejection, file upload and exact download, private sharing/revocation, storage accounting, and encrypted backup/restore (wrong password rejected, original kept and sessions excluded). Missing browser prerequisites fail the acceptance stage; no new runtime dependency or lock changes. Existing full pytest and native GUI suites cover additional recovery, resumable uploads, quotas, scanner and security controls. The final aggregate package verification job requires all runner build/acceptance jobs to pass.

Record the exact workflow/job IDs and outcomes when complete. No live Cloudflare, SSH, production DNS, real user data, OS-wide security-policy changes, release or deployment are authorized. Native dialogs, hardware-dependent behavior, normal OS download trust prompts, signing/notarization and independent security review remain separate gates. Do not promote or replace prior candidates on an incomplete or failed run.
