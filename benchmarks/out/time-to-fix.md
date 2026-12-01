# Measured Time-to-Fix Benchmark (`vulnerable-mern`)

Run on 2026-12-01 across **5 consecutive runs** of `samples/vulnerable-mern` through SPECTRA's HTTP routes, run locally in-process with a fake GitHub transport (upload, scan/analyze, approve, generate, static proof, deliver, open PR).

Reproduce:

```bash
npm run bench:time-to-fix
```

## Summary Latencies (5 iterations)

| Stage | Median (ms) | Median (s) | p90 (ms) | p90 (s) |
|---|---:|---:|---:|---:|
| 1. Upload (`POST /projects/upload`) | 21.05 | 0.021 | 54.7 | 0.055 |
| 2. Scan & Analyze (`POST /remediation/sessions`) | 47.68 | 0.048 | 144.85 | 0.145 |
| 3. Approve (`POST /approve`) | 14.7 | 0.015 | 16.16 | 0.016 |
| 4. Generate Fixes (`POST /fixes`) | 47.78 | 0.048 | 484.57 | 0.485 |
| 5. Static Proof (`proveStatically`) | 10.22 | 0.01 | 20.3 | 0.02 |
| 6. Deliver Bundle (`POST /deliver`) | 40.62 | 0.041 | 53.92 | 0.054 |
| 7. Open PR (`POST /pull-request`) | 12.61 | 0.013 | 40.5 | 0.041 |
| **End-to-end (detect-to-PR open)** | **193.35** | **0.193** | **815** | **0.815** |

- Findings detected & fixed per run: **4 detected / 4 fixed** (`server.js` + `src/Comment.jsx`)
- API metric from the same local run: `GET /remediation/metrics/pull-requests` `medianMinutesDetectToPr`: **0.003 min**

## Test Environment

- OS: `win32 10.0.26200 (x64)`
- Node: `v26.13.0`
- CPU: `Intel(R) Core(TM) 5 120U` (12 logical cores), RAM: 15.7 GB
- Database: Local PostgreSQL on 127.0.0.1:5433
- GitHub transport: Local in-process fake GitHub HTTP handler (zero network latency)

## Published Industry Baselines (checked 2026-12-01)

- **Inline PR-time manual remediation (warm context):** **90 minutes (1.5 hours)** median overall for new CodeQL pull-request alerts (**nearly 3 hours** for XSS, **3.7 hours** for SQL injection), compared with **28 minutes** overall (**22 minutes** XSS, **18 minutes** SQLi) using GitHub Copilot Autofix — [GitHub Blog (Aug 2024 / Jan 2025)](https://github.blog/news-insights/product-news/secure-code-more-than-three-times-faster-with-copilot-autofix/).
- **Repository-wide critical backlog average:** **26 days** average fix time for critical vulnerabilities in 2025 (down 30% from **37 days** in 2024) — [GitHub Octoverse 2025](https://github.blog/news-insights/octoverse/octoverse-a-new-developer-joins-github-every-second-as-ai-leads-typescript-to-1/).
- **Enterprise backlog fix half-life:** **243 days** across all scan types (**358 days** for third-party SCA) across 1.6M apps — [Veracode 2026 State of Software Security](https://www.veracode.com/wp-content/uploads/2026-State-of-Software-Security-Report.pdf).

## Scope & Caveats

- Measures **local detect-to-PR-open time** (excluding remote GitHub API network round-trips, CI runner wait time, and human review/merge latency).
- `vulnerable-mern` is a compact sample repository; timings for larger repositories were not measured here. Container build verification was disabled for this run (`SPECTRA_CONTAINERS=off`).
