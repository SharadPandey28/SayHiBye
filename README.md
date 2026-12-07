# SayHiBye

> Real-time chat where messages are encrypted in the browser before they ever reach the server.

**Stack:** Node.js · Express · Socket.IO · MongoDB · Redis (optional) · WebCrypto
**Crypto:** ECDH P-256 (default) or Diffie–Hellman RFC 3526 Group 14 · HKDF-SHA-256 · AES-256-GCM
**Deploy:** Render + MongoDB Atlas + Upstash Redis (free tier)

[![CI](https://github.com/SharadPandey28/SayHiBye/actions/workflows/ci.yml/badge.svg)](https://github.com/SharadPandey28/SayHiBye/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-00f5a0.svg)](LICENSE)

**Live demo:** https://sayhibye-9kui.onrender.com
*(Render appended a suffix because `sayhibye` was already taken. Free instance — the first request can take 30–60s to wake up.)*

---

## What it is

SayHiBye is a full-stack, end-to-end encrypted chat application. Two or more users exchange **only public keys** through a Socket.IO relay. Each client derives the same shared secret locally, turns it into an AES key with HKDF, and encrypts every message with AES-256-GCM. The server stores room metadata and audit events, but **never receives a private key or a plaintext message**.

It is also a teaching project: the crypto layer sits behind a `CryptoProvider` interface, so the app can run classic Diffie–Hellman (for demonstrating the math) or production-grade ECDH P-256 by changing one line.

---

## Features

### Encryption
- **ECDH P-256** with WebCrypto by default; **DH RFC 3526 Group 14 (2048-bit)** available as an educational mode.
- **HKDF-SHA-256** key derivation with domain separation.
- **AES-256-GCM** authenticated encryption, random 96-bit IV per message.
- **Key fingerprints / SAS** — both users see the same short code and can compare it out loud to detect a man-in-the-middle.
- Fresh key pair per session → **forward secrecy** for past sessions.
- Private keys never leave the browser (no export, no storage, no network transfer).
- Group rooms (2–10) use **pairwise envelopes**, so every member has a distinct key.

### Product
- JWT authentication, bcrypt password hashing, case-insensitive unique usernames.
- Host-approved rooms, pending-request queue, request expiry, host transfer on disconnect.
- Reconnect support: the socket rejoins the room and **regenerates keys**.
- Typing indicators, room capacity, member list, live key-exchange visualization.
- Admin dashboard: live rooms, pending requests, message counts, audit log, user blocking, password change.
- Blocked users cannot open a socket; roles are read from the database, not trusted from the JWT.

### Reliability & security
- Strict CSP: external scripts, no inline event handlers, `script-src-attr 'none'`.
- Rate limiting: REST (per IP with `trust proxy`) + per-socket token bucket.
- Input whitelisting for usernames, room IDs, ciphertext shape, and public keys.
- MongoDB TTL indexes for sessions (30d) and audit logs (90d).
- Redis is optional: the app runs on a single instance without it.
- Graceful shutdown on `SIGTERM`, liveness (`/health`) and readiness (`/ready`) endpoints.
- Docker image runs as a non-root user.
- Unit tests for the crypto layer, rate limiter, and sanitizers; GitHub Actions CI.

---

## Architecture

```
┌──────────────┐        public keys only         ┌──────────────┐
│   Browser A  │ ──────────────────────────────▶ │              │
│              │                                 │  Node.js     │
│  ECDH / DH   │        ciphertext only          │  Socket.IO   │
│  HKDF        │ ◀────────────────────────────── │  relay       │
│  AES-256-GCM │                                 │              │
└──────────────┘                                 └──────┬───────┘
       ▲                                                │
       │              ┌─────────────────────────────────┼─────────────────┐
       │              │                                 │                 │
┌──────┴───────┐      ▼                                 ▼                 ▼
│   Browser B  │   MongoDB Atlas                    Upstash Redis     Audit log
│              │   rooms / users / sessions         (optional)        (metadata
│  same secret │   metadata + counters               adapter          only)
└──────────────┘
```

### Message flow

1. Both clients generate an ephemeral key pair in the browser.
2. Each emits its **public key**; the server broadcasts it to the room.
3. Each client computes the shared secret with its own private key.
4. HKDF derives a 256-bit AES-GCM key.
5. The sender encrypts once **per recipient** and addresses each envelope.
6. The server routes the ciphertext to the target socket and increments a counter.
7. The recipient decrypts locally.

The server sees `{ to, iv, data, senderName }` — never the key and never the plaintext.

### Group chat

Pairwise Diffie–Hellman scales as O(n²), so for a 10-person room each client holds 9 keys and a message is encrypted 9 times. That is the deliberate trade-off in this project:

- simple, no group-key distribution protocol;
- a compromised member cannot read messages sent **to other members**;
- cost is O(n) small AES operations per message (AES-GCM is cheap).

The alternative — a host-generated group key distributed pairwise and rotated on leave — is the next step (see [Roadmap](#roadmap)).

---

## Security model

| Property | Status |
|---|---|
| Message content confidential from the server | ✅ Server only relays ciphertext |
| Message integrity / tamper detection | ✅ AES-GCM authentication tag |
| Forward secrecy between sessions | ✅ New ephemeral key pair per session |
| Forward secrecy within a long session | ❌ No ratchet (see roadmap) |
| Server cannot impersonate a user by swapping keys | ⚠️ Mitigated by comparing the SAS fingerprint out-of-band; not automatic |
| Metadata privacy (who, when, room, message counts) | ❌ Visible to the server by design |
| Private key exposure to XSS | ✅ Keys exist only in memory; JWT is in `localStorage` (trade-off) |
| Brute-force protection | ✅ bcrypt cost 12 + per-IP and per-socket rate limits |

**Important honesty note:** Diffie–Hellman without authentication is vulnerable to an active man-in-the-middle. This project shows the **fingerprint** for both users to compare; that is trust-on-first-use (TOFU), not a full identity system. A production design would add long-term identity keys that sign ephemeral keys (like Signal's prekeys).

---

## Project structure

```
SayHiBye/
├── src/
│   ├── server.js              # Express + Socket.IO, CSP, health, shutdown
│   ├── config/
│   │   ├── index.js           # env config + production secret guards
│   │   └── logger.js          # pino
│   ├── db/
│   │   ├── mongo.js           # models, migrations, admin seed
│   │   └── redis.js           # optional adapter connection
│   ├── middleware/
│   │   └── auth.js            # JWT + socket auth (blocked users, DB role)
│   ├── routes/
│   │   ├── auth.js            # register / login / me / change-password
│   │   └── admin.js           # live stats, users, rooms
│   ├── socket/
│   │   ├── handlers.js        # rooms, approval, keys, messages, rejoin
│   │   └── store.js           # in-memory live room state
│   └── utils/
│       ├── rateLimit.js       # per-socket token bucket
│       └── sanitize.js        # username / room whitelists
├── public/
│   ├── index.html             # chat UI (HTML only)
│   ├── app.js                 # chat client logic
│   ├── admin.html             # admin UI (HTML only)
│   ├── admin.js               # admin logic
│   └── crypto/
│       └── provider.js        # CryptoProvider, DH, ECDH, fingerprints
├── test/                      # vitest unit tests
├── docs/DEPLOY.md             # step-by-step deployment guide
├── Dockerfile
├── render.yaml
└── .github/workflows/         # CI + deploy
```

---

## Local development

### 1. Clone and install

```bash
git clone https://github.com/SharadPandey28/SayHiBye.git
cd SayHiBye
npm ci
cp .env.example .env
```

### 2. Start MongoDB and Redis

```bash
docker run -d --name sayhibye-mongo -p 27017:27017 mongo:7
docker run -d --name sayhibye-redis -p 6379:6379 redis:7
```

In `.env`:

```env
NODE_ENV=development
MONGO_URI=mongodb://localhost:27017/dhsecurechat
REDIS_URL=redis://localhost:6379
JWT_SECRET=any_dev_secret
ADMIN_PASSWORD=admin-dev-password
ALLOWED_ORIGIN=http://localhost:3001
```

Redis is optional — if you skip it, the app logs a warning and runs single-instance.

### 3. Run

```bash
npm run dev
```

- Chat: http://localhost:3001
- Admin: http://localhost:3001/admin.html (username `admin`, password `ADMIN_PASSWORD`)

> Register at least two accounts, open two browser profiles, create a room in one and join with the other.

### 4. Test

```bash
npm test
```

The suite covers ECDH agreement, DH Group 14 agreement, HKDF + AES-GCM round-trips, tamper rejection, invalid-key rejection, fingerprint equality, socket room/approval/message routing, reconnect/rejoin, host transfer, rate limiting, and sanitizers (27 tests).

---

## Configuration

| Variable | Required | Description |
|---|---|---|
| `NODE_ENV` | Yes | `production` enables secret guards and secure defaults |
| `PORT` | No | Defaults to `3001`; **Render injects this — do not override it** |
| `MONGO_URI` | Yes | MongoDB Atlas or local connection string |
| `REDIS_URL` | No | Enables the Socket.IO Redis adapter; app works without it |
| `JWT_SECRET` | Yes (prod) | 64-char random hex; production refuses to boot without it |
| `JWT_EXPIRES_IN` | No | Defaults to `7d` |
| `ADMIN_PASSWORD` | Yes (prod) | Used only when the admin user is first seeded |
| `ALLOWED_ORIGIN` | No | Comma-separated CORS origins; Render URL auto-detected |

Generate a secret:

```bash
node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
```

---

## Socket events

| Event | Direction | Purpose |
|---|---|---|
| `create_room` | C → S | Create and join a room |
| `check_room` | C → S | Validate a room code before requesting |
| `request_join` | C → S | Ask the host for approval |
| `approve_request` / `reject_request` | C → S | Host decision |
| `public_key` | C ↔ S | Broadcast an ephemeral public key |
| `peer_key` | S → C | Deliver a peer's public key |
| `message` | C ↔ S | Relay an encrypted envelope to one recipient |
| `rejoin_room` | C → S | Re-attach after a socket reconnect |
| `typing` | C → S | Ephemeral typing indicator |
| `host_changed` | S → C | Host transfer on disconnect |

---

## Deployment

The full walkthrough (Atlas, Upstash, Render, UptimeRobot, custom domain) is in **[docs/DEPLOY.md](docs/DEPLOY.md)**.

Quick version with the Blueprint:

1. Push this repo to GitHub.
2. Render → **New → Blueprint** → select the repo (`render.yaml`).
3. Add `MONGO_URI`, `REDIS_URL`, `JWT_SECRET`, `ADMIN_PASSWORD`.
4. Deploy. Render injects `PORT`; the app binds to it.
5. Point UptimeRobot at `/health` every 5–10 minutes to reduce cold starts.

Production boots are fail-fast: missing `JWT_SECRET`, `MONGO_URI`, or `ADMIN_PASSWORD` stops the process with a clear error instead of running insecurely.

---

## Design decisions (useful for interviews)

- **Why DH *and* ECDH?** DH is the classic teaching primitive; ECDH P-256 is what I would actually ship (≈128-bit security, compact keys, native WebCrypto). The provider interface makes the swap one line and keeps the UI code algorithm-agnostic.
- **Why HKDF instead of hashing the secret?** Raw DH output is not uniformly distributed. HKDF extracts and expands, and the `info` string gives domain separation.
- **Why AES-GCM?** AEAD: confidentiality + integrity, no padding oracle, tamper detection for free.
- **Why pairwise envelopes?** Correctness first: the original single-key design silently broke 3+ member rooms. Pairwise is easy to reason about and keeps blast radius small.
- **Why an in-process token bucket?** Socket rate limiting is connection-local. Sending every event to Upstash added latency and burned the free command quota; Redis is now only the adapter.
- **Why in-memory room state?** Live state is ephemeral by design. On boot, stale `active` rows are reconciled to `closed`; empty rooms get a 2-minute grace window so a dropped client can rejoin.
- **Why fingerprints?** Unauthenticated DH is MITM-able. An out-of-band short authentication string is the cheapest honest mitigation and makes the limitation visible instead of hiding it.

---

## Roadmap

- [ ] Signal-style double ratchet for post-compromise security within a session.
- [ ] Long-term identity keys + signed prekeys (remove the TOFU caveat).
- [ ] Group sender keys with rotation on member leave.
- [ ] Redis-backed room state for horizontal scaling and restart survival.
- [ ] httpOnly cookie sessions + CSRF protection instead of `localStorage` JWT.
- [ ] Playwright two-browser E2E test asserting the wire contains only ciphertext.
- [ ] Optional encrypted message history.
- [ ] File/image transfer with chunked encryption.

---

## License

MIT © 2026 Sharad Pandey — see [LICENSE](LICENSE).
