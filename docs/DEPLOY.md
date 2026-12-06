# Deployment Guide

**Stack:** Render (free web service) + MongoDB Atlas M0 + optional Upstash Redis + UptimeRobot
**Cost:** $0/month (a custom domain is ~$8–15/year)

---

## 0. Before you deploy

Production mode is fail-fast. The server will **not boot** if any of these are missing or left at their development defaults:

- `JWT_SECRET`
- `MONGO_URI`
- `ADMIN_PASSWORD`

This is intentional: a default JWT secret means anyone can forge an admin token.

---

## 1. MongoDB Atlas (free M0)

1. Sign up at https://cloud.mongodb.com
2. **Build a Database → M0 Free**, region closest to your Render region (Oregon/US West).
3. Create a database user (e.g. `sayhibye_user`) and save the password.
4. **Network Access → Add IP Address → `0.0.0.0/0`** (Render uses dynamic IPs).
5. **Connect → Drivers** and copy the URI:

```text
mongodb+srv://sayhibye_user:<password>@cluster0.xxxxx.mongodb.net/dhsecurechat
```

URL-encode special characters in the password (e.g. `@` → `%40`).

---

## 2. Upstash Redis (optional)

Redis is only used for the Socket.IO adapter (multi-instance fan-out). A single free Render instance runs fine without it.

1. Sign up at https://console.upstash.com
2. **Create Database** → `sayhibye` → region US-East-1.
3. Copy the **Redis URL**:

```text
rediss://default:xxxxx@us1-xxxx.upstash.io:6379
```

> Use `rediss://` (TLS) for Upstash. The free tier has a command/bandwidth quota; this app no longer sends every socket event to Redis, only adapter pub/sub.

---

## 3. Render

### Option A — Blueprint (recommended)

1. Push the repo to GitHub.
2. Render → **New → Blueprint** → select the repo. Render reads `render.yaml`.
3. Fill the secrets when prompted:

| Key | Value |
|---|---|
| `MONGO_URI` | Atlas URI from step 1 |
| `REDIS_URL` | Upstash URL from step 2 (or leave empty) |
| `JWT_SECRET` | `node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"` |
| `ADMIN_PASSWORD` | a strong password (used only for the first admin seed) |
| `ALLOWED_ORIGIN` | optional; `https://your-app.onrender.com` |

### Option B — Manual web service

- Runtime: **Node**
- Build: `npm ci`
- Start: `npm start`
- Health check path: `/health`
- Plan: **Free**

**Do not set `PORT`.** Render injects it and routes to that port. The app already reads `process.env.PORT`.

### After the first deploy

1. Open `https://your-app.onrender.com/`.
2. Register two accounts (open two browser profiles or one incognito window).
3. Create a room in one and join from the other.
4. Open `/admin.html`, log in as `admin` with `ADMIN_PASSWORD`, and **change the password** from the dashboard.

---

## 4. GitHub Actions (optional CI/CD)

`.github/workflows/ci.yml` runs syntax checks and tests on every push/PR.

`.github/workflows/deploy.yml` runs the tests, then optionally triggers a Render deploy:

1. Render → your service → **Settings → Deploy Hook** → copy the URL.
2. GitHub → **Settings → Secrets and variables → Actions** → new secret `RENDER_DEPLOY_HOOK`.
3. Push to `main`.

If you use Render's built-in auto-deploy (enabled in `render.yaml`), you can skip the hook; the workflow will simply run tests.

---

## 5. UptimeRobot (keeps the free instance warm)

1. https://uptimerobot.com → **Add New Monitor**
2. Type: HTTP(S)
3. URL: `https://your-app.onrender.com/health`
4. Interval: **5 minutes**

Free Render services sleep after ~15 minutes of inactivity. Pinging `/health` keeps the instance awake (one always-on free service is ~730 hours/month, within the 750-hour free allowance).

Even with a warm instance, **deploys restart the process**, so live rooms are intentionally ephemeral: the server reconciles stale `active` rows to `closed` on boot, and clients are told to rejoin. This is a deliberate single-instance design (see the roadmap for Redis-backed room state).

---

## 6. Custom domain + free SSL (optional)

1. Buy a domain (Namecheap / Cloudflare Registrar).
2. Add it to Cloudflare, update nameservers at the registrar.
3. DNS → CNAME `@` (or `www`) → `your-app.onrender.com`, proxy **on**.
4. Render → your service → **Custom Domains** → add the domain.
5. Set `ALLOWED_ORIGIN=https://yourdomain.com` in Render (comma-separate multiple origins).

Render and Cloudflare both provide TLS; Cloudflare's proxy handles the browser side.

---

## 7. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Deploy exits immediately | Missing `MONGO_URI`, `JWT_SECRET`, or `ADMIN_PASSWORD` in production | Set the env vars; check Render logs for the exact error |
| `MongoServerError: bad auth` | Wrong password / unencoded special characters | Reset the Atlas user; URL-encode the password |
| Mongo connection timeout | Render IP not allowlisted | Atlas → Network Access → `0.0.0.0/0` |
| 502 / endless cold start | Instance suspended or crash loop | Check Render Events + Logs; free hours exhausted? |
| Everyone gets 429 after a few logins | `trust proxy` missing | Fixed in `src/server.js`; make sure you are on this version |
| Socket connects then disconnects | CORS origin mismatch | Set `ALLOWED_ORIGIN` or rely on `RENDER_EXTERNAL_URL` |
| Room "does not exist" after idle | Free instance slept; live rooms are in memory | Expected; the client shows a rejoin message. Use UptimeRobot or upgrade |
| Messages fail after reconnect | Old version lacked `rejoin_room` | Fixed; the client regenerates keys and rejoins |

### Health endpoints

- `GET /health` — liveness, used by Render (status, uptime, active rooms).
- `GET /ready` — readiness (Mongo connection, Redis status). Returns 503 if Mongo is not connected.

---

## 8. Local Docker

```bash
docker build -t sayhibye .
docker run --rm -p 3001:3001 \
  -e NODE_ENV=production \
  -e PORT=3001 \
  -e MONGO_URI="mongodb://host.docker.internal:27017/dhsecurechat" \
  -e JWT_SECRET="$(node -e "console.log(require('crypto').randomBytes(64).toString('hex'))")" \
  -e ADMIN_PASSWORD="change-me-now" \
  sayhibye
```

The image runs as the non-root `node` user and has a `HEALTHCHECK` against `/health`.

---

## 9. Cost summary

| Service | Cost | Limits |
|---|---|---|
| Render web service | Free | 750 hrs/month, sleeps after 15 min idle |
| MongoDB Atlas M0 | Free | 512 MB |
| Upstash Redis | Free | Command/bandwidth quota |
| UptimeRobot | Free | 50 monitors, 5-min interval |
| Cloudflare | Free | Unlimited bandwidth |
| **Total** | **$0/mo** | Domain optional |
