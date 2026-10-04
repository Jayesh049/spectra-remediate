# Deploy SPECTRA on Render

**Prefer manual setup if Blueprint is flaky:** see [`render-manual.md`](./render-manual.md).

The Blueprint in [`render.yaml`](../../render.yaml) creates three services:

| Service | Type | URL (default names) | Role |
| --- | --- | --- | --- |
| `spectra-remediate-site` | Static | https://spectra-remediate-site.onrender.com | Hero / marketing home (HTML **plus** `site/assets/*.mp4` — see `site/README.md`) |
| `spectra-remediate-web` | Web (Node) | https://spectra-remediate-web.onrender.com | Console (login → Remediate) |
| `spectra-remediate-api` | Web (Node) | https://spectra-remediate-api.onrender.com | API |

> Do **not** use `spectra-web` / `spectra-api` / `spectra-site` — those names already belong to
> another app on the account (**Spectra Aviation Capital**). Signing in there will never reach Remediate.

Linked flow: **site → web `/login?next=/remediate` → api**.

## 1. Prerequisites

1. Private GitHub repo pushed (this one: `Jayesh049/spectra-remediate`).
2. A Neon (or other) Postgres database with migrations already applied, **or** leave it empty and let the API migrate on boot.
3. A [Render](https://dashboard.render.com) account connected to GitHub.

## 2. Create the Blueprint

1. Open [Render → Blueprints](https://dashboard.render.com/blueprints) → **New Blueprint Instance**.
2. Select the `spectra-remediate` repo, branch `main`, Blueprint path `render.yaml`.
3. Apply. Render creates the three services.

## 3. Set database secrets on `spectra-remediate-api` (required)

If these are empty, the API falls back to `127.0.0.1` and the deploy fails with
`connect ECONNREFUSED 127.0.0.1:5432`.

In **spectra-remediate-api → Environment**, paste the same Neon values as local `.env`:

| Key | Value to set |
| --- | --- |
| `AISE_PG_HOST` | Neon **direct** host (no `-pooler`), e.g. `ep-….c-7.us-east-2.aws.neon.tech` |
| `AISE_PG_DATABASE` | `neondb` |
| `AISE_PG_ADMIN_USER` | `neondb_owner` |
| `AISE_PG_ADMIN_PASSWORD` | from Neon / your local `.env` (do not commit) |
| `AISE_PG_APP_PASSWORD` | from your local `.env` (unquoted; the `#` is part of the password) |

Already set by the Blueprint (leave as-is unless you changed them):

- `AISE_PG_PORT=5432`
- `AISE_PG_SSL=require`
- `AISE_PG_SCHEMA=spectra`
- `AISE_PG_APP_USER=aise_app`

Save → **Manual Deploy**. Logs should show `Postgres host: ep-…` then seed, then `API listening`.

Demo login after seed: `owner@demo.aisecurity` / `demo-password` — change this before any real use.

## 4. Confirm the three URLs match

If Render had to rename a service (name taken), update:

- `spectra-site` env `SPECTRA_APP_ORIGIN` → console URL  
- `spectra-web` env `NEXT_PUBLIC_API_URL` / `NEXT_PUBLIC_MARKETING_URL`  
- `spectra-api` env `CORS_ORIGIN` (comma-separated console + site)  

Then clear build cache / redeploy site and web so `NEXT_PUBLIC_*` is baked in.

## 5. Plans and disks

- **Site** is a static CDN host (no `plan` field — Render does not allow `plan` on static sites).
- **Web** and **API** use `plan: free` (may spin down when idle).
- On free, API uploads live in ephemeral disk and are lost on redeploy.
- For lasting uploads: set `spectra-api` to **starter**, add a disk at `/var/data`, and set `ARTIFACTS_DIR=/var/data/artifacts` (see comments in `render.yaml`).

## 6. Local check of the same scripts

```bash
bash scripts/render/build-site.sh
bash scripts/render/build-web.sh
bash scripts/render/build-api.sh
```

## 7. Custom domains (optional)

Attach domains in each service’s **Settings**, then point the three env vars above at those hostnames and redeploy.
