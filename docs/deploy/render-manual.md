# Manual Render setup (no Blueprint)

Create **three** services from GitHub repo `Jayesh049/spectra-remediate`, branch `main`.
Use these exact names so URLs match the env values below.

---

## 1. Console (do this first)

**New → Web Service**

| Field | Value |
| --- | --- |
| Name | `spectra-remediate-web` |
| Runtime | Node |
| Branch | `main` |
| Root Directory | *(leave empty)* |
| Build Command | `bash scripts/render/build-web.sh` |
| Start Command | `node scripts/render/start-web.mjs` |
| Instance | Free |
| Health Check Path | `/login` |

**Environment**

| Key | Value |
| --- | --- |
| `NODE_VERSION` | `20.18.0` |
| `NODE_ENV` | `production` |
| `PORT` | `3000` |
| `NEXT_PUBLIC_API_URL` | your **real** API URL (see below if Render adds a suffix) |
| `NEXT_PUBLIC_MARKETING_URL` | your **real** site URL |

Deploy. Wait until status is **Live**. Open:

`https://spectra-remediate-web.onrender.com/login`

You should see **SPECTRA Remediate** sign-in (not the Render wake screen stuck forever).

---

## 2. API

**New → Web Service**

| Field | Value |
| --- | --- |
| Name | `spectra-remediate-api` |
| Runtime | Node |
| Branch | `main` |
| Root Directory | *(leave empty)* |
| Build Command | `bash scripts/render/build-api.sh` |
| Start Command | `bash scripts/render/start-api.sh` |
| Instance | Free |
| Health Check Path | `/auth/sso/config` |

**Environment**

| Key | Value |
| --- | --- |
| `NODE_VERSION` | `20.18.0` |
| `NODE_ENV` | `production` |
| `PORT` | `4000` |
| `ARTIFACTS_DIR` | `artifacts` |
| `CORS_ORIGIN` | your **exact** console URL + site URL, comma-separated (must match the browser Origin) |
| `JWT_SECRET` | *(Generate)* |
| `AISE_SCAN_RUNNER` | `1` |
| `AISE_PG_HOST` | your Neon **direct** host (no `-pooler`), e.g. `ep-<endpoint>.<region>.aws.neon.tech` |
| `AISE_PG_PORT` | `5432` |
| `AISE_PG_DATABASE` | `neondb` |
| `AISE_PG_SCHEMA` | `spectra` |
| `AISE_PG_SSL` | `require` |
| `AISE_PG_ADMIN_USER` | `neondb_owner` |
| `AISE_PG_ADMIN_PASSWORD` | from local `.env` — **no quotes** |
| `AISE_PG_APP_USER` | `aise_app` |
| `AISE_PG_APP_PASSWORD` | from local `.env` — **no quotes around the value** |

> If your `.env` wraps a password in `"` quotes, paste it on Render **without** them.

Deploy. Logs must show `Postgres host: ep-…` (your Neon host) then seed, then listening.

Demo login: `owner@demo.aisecurity` / `demo-password`

---

## 3. Hero site (static)

**New → Static Site**

| Field | Value |
| --- | --- |
| Name | `spectra-remediate-site` |
| Branch | `main` |
| Build Command | `node scripts/render/build-site.mjs` |
| Publish Directory | `site` |

**Environment**

| Key | Value |
| --- | --- |
| `SPECTRA_APP_ORIGIN` | `https://spectra-remediate-web-fxmi.onrender.com` (your live frontend URL) |
| `NODE_VERSION` | `20.18.0` |

Open: `https://spectra-remediate-site.onrender.com`

---

## If a name is taken

Render may give you a URL like `spectra-remediate-api-xxxx.onrender.com`.  
Then update:

1. Web → `NEXT_PUBLIC_API_URL` → that API URL → **Clear build cache & deploy**
2. API → `CORS_ORIGIN` → your real web + site URLs → redeploy
3. Site → `SPECTRA_APP_ORIGIN` → your real web URL → redeploy

---

## Delete old colliding services

Do **not** use `spectra-web` / `spectra-api` / `spectra-site` (other product).  
If you have broken Blueprint copies, suspend/delete them so you only keep the three `spectra-remediate-*` services above.
