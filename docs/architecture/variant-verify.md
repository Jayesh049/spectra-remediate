# Multi-variant fixes + free local verify

## Choices locked
- **1C** — 3–5 separate fix variant ZIPs (try each)
- **2 free stack** — Newman (Postman CLI) + OWASP ZAP Docker; Burp Community = manual proxy

## Flow
1. Upload & scan sample ZIP
2. **Generate variant ZIPs** (Upload or Finding detail)
3. Download each `strategyId.zip`
4. **Verify local (Newman+ZAP)** on a variant (starts `server.js` when present)

## API
- `POST /projects/:id/remediate/variants`
- `GET /projects/:id/variants/:setId`
- `GET /variants/download?key=...`
- `POST /projects/:id/variants/:setId/verify-local` `{ "strategyId": "sanitize_operators" }`

## Free tools
| Tool | Role |
|------|------|
| Newman | Postman collection runner |
| OWASP ZAP `zap-baseline.py` | Free DAST (Burp Scanner alternative) |
| Burp Community | Manual intercept proxy `:8080` |

Requires Docker for ZAP. Without Docker, Newman still runs and the report notes ZAP unavailable.
