# Security status — unpublished pre-release

The RC1 baseline passed 82 Windows tests and 80 each on Linux/macOS (two Windows-only skips), source and frozen GUI checks on four targets, real offline ClamAV engine checks and six-package SHA-256 verification. These results apply only to 56d0f7f292524535c1e269f4dcbfa6ae51a4d638. Re-run verification for this successor.

Trust the local OS operator and bundled assets. Website accounts have no OS administration rights. The desktop API is a separate random-capability loopback origin with explicit methods, exact Host/Origin, proxy/Fetch Metadata checks, strict CSP, request caps and no privileged injected bridge. It is not protection against same-account malware or a compromised OS.

Private data is outside the web assets. Windows ACLs restrict the dedicated directory to the account and SYSTEM; administrators remain trusted. Unix uses private permissions. MFA seeds remain in SQLite protected by OS permissions, not a credential vault. Logical quota does not cap total disk overhead. Backups omit ephemeral credentials and restore into new data. Older builds/direct library calls do not honor all current locks. ClamAV required mode rejects failed scans of new uploads; existing files and production signatures remain separate verification gates. The login limiter and resource caps do not replace network-layer protection.

Before production: independent ASVS Level 2 assessment and threat model, penetration and resource exhaustion tests, manual OS acceptance tests, fresh signature testing, authorized live connectivity verification, full frozen dependency/license review and code signing/notarization. No claim of certification, no publication or deployment.
