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
