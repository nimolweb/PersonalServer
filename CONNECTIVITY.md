# Connectivity setup — development preview, do not expose this build

This version validates domain settings locally and tests signed Access assertions with generated RSA keys. It does not fetch production signing keys, validate real DNS, start cloudflared, open SSH, or permit public requests. The public Flask server gate remains local-only. Do not connect this build to a live tunnel. Complete end-to-end tests, the production request gate, trusted key retrieval and rotation, HTTPS cookies, and origin isolation first.

## Planned secure Named Tunnel setup (after verification)

1. Use your own Cloudflare account and domain. Add the domain and complete DNS setup in your account.
2. Configure a self-hosted Access application for the exact hostname (e.g. app.example.com); use a deny-by-default allow policy for intended users and require MFA for administrators. Record the Access application AUD tag and team name. Never share the tunnel token in Git or logs.
3. In Personal Server's desktop Domain setup section, enter the hostname, team name, AUD tag, and local port. The preview is not a connectivity check.
4. Once a verified production build is available, create a named tunnel in your Cloudflare dashboard, with the HTTP origin shown by the preview and the Access policy enabled. Install cloudflared from the official source. Store its token using protected local credentials, with rotation and explicit start approval.
5. Confirm a missing, expired, forged, wrong-audience or wrong-issuer Access assertion is rejected at the origin. The application still requires its own user login, MFA and role permissions; Cloudflare is an independent layer.

Official references:
- https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/
- https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/
- https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/application-token/

## Optional SSH/SFTP (manual guidance only)

SSH is separate from website accounts. Do not enable SSH on behalf of a website administrator. The trusted OS operator should install the supported OpenSSH package for their OS, create a dedicated non-root account, and provision a passphrase-protected Ed25519 client key. Keep the private key on the client. Configure key-only login, disable root and password login, restrict allowed OS users, and validate effective sshd configuration locally before any change. Keep port 22 closed to the public Internet. For approved remote access, use a separate SSH hostname and identity-gated Cloudflare Access policy with MFA; do not reuse the public web application's permissions. Cloudflare client setup varies by access method. Verify connectivity and revocation before relying on remote access. This build never changes sshd, firewall rules, DNS or Cloudflare settings.


Build 4 adds bounded HTTPS key retrieval and an explicit AccessGate HTTP integration tested offline. The launchers intentionally do not expose this integration until the remaining security and tunnel lifecycle work is complete. Named Tunnel and Quick Tunnel process management, real provider tests and guided OpenSSH service configuration are still pending. Do not connect the development app to a live tunnel.

## Build 5 desktop development tunnel controls

Install a current official cloudflared binary first (token-file support requires 2025.4.0 or newer). Local Only is default. Stop the current server before changing modes. Quick Tunnel is for temporary testing only; the origin rejects requests until the generated hostname is known, and app authentication remains required. For Named Tunnel, configure the Cloudflare Access application and published hostname in your own dashboard, route HTTP to 127.0.0.1:<port>, and supply the team and AUD in the local desktop. Place the token in cloudflare.token in the OS private data directory; restrict access to the current account (0600 on Unix; restrict the Windows ACL before use). Do not copy a real token into source or logs. The desktop passes the file path, not its contents, to cloudflared. A process-running status is not remote verification. Stop terminates the managed child. SSH/SFTP client discovery is read-only; installation and server configuration remain manual. No actual cloud traffic is used in tests.

Build 6: The desktop SSH guide produces a separate published SSH route, client ProxyCommand and SSH/SFTP commands. Configure a separate non-root OS account, key-only authentication, host key verification and MFA-protected Cloudflare Access manually before adding the route. No automatic service or firewall changes. See https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/use-cases/ssh/ssh-cloudflared-authentication/. The optional reconnect checkbox allows at most three child process restarts with increasing delay, only while the approved origin is running. Quick URLs may change. Stop cancels retries. No live tunnel is exercised by tests.
