# Connectivity — local testing only

Local Only is the default. The owner must explicitly approve public modes for each session. Live Cloudflare and SSH/SFTP verification requires separate authorization and is not part of this pre-release. Do not expose the desktop control API or its random capability URL. Only the application server's selected loopback port is a possible tunnel origin.

## Named Tunnel

After authorization, install an official supported cloudflared (token-file support requires 2025.4.0+). In your own Cloudflare account configure a named tunnel and a self-hosted Access application for the exact hostname with deny-by-default identity policy and MFA. Set its HTTP service to 127.0.0.1:<application port>. Enter domain, team name and AUD in the desktop; the preview validates format only. Store the token in cloudflare.token in the dedicated private data directory, 0600 on Unix or the restricted Windows ACL. Never paste it into Git, logs or public URLs. Start only with explicit approval and validate missing/expired/forged/wrong-audience assertions, application login and MFA separately. The application validates Access assertions at the origin and binds sessions to the Access identity. A running process is not proof of remote connectivity.

Quick Tunnel is for temporary testing only; URLs can change on restart. The application requires login. Optional reconnect allows at most three process restart attempts per approved session; Stop cancels retries.

## SSH/SFTP

Manual guidance only. Use a separate non-root OS account, key-only authentication, no root/password login, host key verification and a separate MFA-protected Access application. Do not expose port 22 publicly. The desktop generates a route and client configuration but does not install or change sshd, firewall or DNS. Verify revocation and connectivity separately after authorization.

Official docs: https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/ and https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/ .

## Phase 6.1 — offline security hardening

The origin validates RS256 Access assertions against the configured issuer's bounded key set. Reject unsupported critical JOSE headers, empty/oversized key IDs, private JWK material, weak/oversized RSA keys, invalid subject and non-integer or inverted validity dates. Keys rotate on the bounded cache interval; expired keys are not used after refresh failure. No token-provided URL is fetched. A successful preview never asserts DNS, network or Access policy verification.

Named token files must be regular, single-link, absolute, private and non-reparse files. Recheck on every child launch/reconnect. A failed revalidation or launch stops automatic retries and requires new explicit approval. A lost local origin immediately invalidates public status and authorization; the supervisor then stops the managed process. Quick Tunnel output accepts only a delimited HTTPS trycloudflare.com URL, not embedded or suffixed lookalikes. Local Only rejects proxy and Cloudflare headers by presence, even when empty. No credentials are copied into child arguments, output logs, or backups. The private local OS account and trusted cloudflared installation remain trust boundaries; filesystem checks are not a defense against a malicious same-account process replacing a file between validation and cloudflared opening it.

All Phase 6.1 regression tests use synthetic keys, simulated child processes and loopback/test-client HTTP only. No live DNS, token retrieval, tunnel, remote SSH or Cloudflare account changes are authorized. Quick Tunnel does not provide Cloudflare Access MFA and is for temporary testing only; prefer Named Tunnel with Access for later private access. Actual cloudflared compatibility, edge policy, token rotation/revocation, remote session behavior, production TLS/DNS and physical device acceptance remain unverified. No deployment or release approval is implied.
