# Security Policy

## Reporting a vulnerability

Please open a private security advisory on GitHub or email the maintainer.
Do not publish a working exploit before a fix is available.

## Threat model

### Protected

- **Message content** from the server, its operators, logs, and database. Only ciphertext is relayed; only message counters are stored.
- **Message integrity** via AES-256-GCM. Tampered ciphertext fails to decrypt.
- **Past sessions** if a password or long-term credential leaks later: each session uses a fresh ephemeral key pair (forward secrecy between sessions).
- **Private keys** from the network: they are generated with WebCrypto and never serialized or transmitted.

### Not protected

- **Metadata**: who is in which room, when, message counts, IP addresses, and audit events are visible to the server.
- **Active man-in-the-middle**: the key exchange is not authenticated. A malicious server could substitute public keys. Users can detect this by comparing the **session fingerprint (SAS)** shown in the UI. This is trust-on-first-use, not a full identity system.
- **Post-compromise security within one session**: there is no ratchet, so a device compromise mid-session exposes that session's traffic.
- **XSS → token theft**: the JWT is stored in `localStorage`. CSP is strict (`script-src 'self'`, no inline handlers), but an XSS bug would still allow token theft. Moving to httpOnly cookies is on the roadmap.
- **Denial of service**: rate limits reduce abuse but a determined attacker can still consume resources.

## Operational notes

- Production refuses to start with a missing/default `JWT_SECRET`, `MONGO_URI`, or `ADMIN_PASSWORD`.
- Admin passwords should be changed from the dashboard after the first login.
- The admin password is only used to seed the first admin; changing the env var later does not reset it.
- Render's free tier sleeps and restarts; live rooms are in memory and are intentionally reconciled to `closed` on boot.
