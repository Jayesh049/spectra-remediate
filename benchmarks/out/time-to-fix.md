# Measured Time-to-Fix Benchmark (`vulnerable-mern`)

Run on 2026-12-01 across **5 consecutive runs** of `samples/vulnerable-mern` through the live SPECTRA HTTP workflow (upload, scan/analyze, approve, generate, static proof, deliver, open PR).

Reproduce:

```bash
npm run bench:time-to-fix
```

## Summary Latencies (5 iterations)

| Stage | Median (ms) | Median (s) | p90 (ms) | p90 (s) |
|---|---:|---:|---:|---:|
| 1. Upload (`POST /projects/upload`) | 31.04 | 0.031 | 42.73 | 0.043 |
| 2. Scan & Analyze (`POST /remediation/sessions`) | 74.67 | 0.075 | 210.68 | 0.211 |
| 3. Approve (`POST /approve`) | 19.03 | 0.019 | 24.45 | 0.024 |
| 4. Generate Fixes (`POST /fixes`) | 72.61 | 0.073 | 620.78 | 0.621 |
| 5. Static Proof (`proveStatically`) | 7.55 | 0.008 | 13.6 | 0.014 |
| 6. Deliver Bundle (`POST /deliver`) | 57.81 | 0.058 | 66.39 | 0.066 |
| 7. Open PR (`POST /pull-request`) | 21.3 | 0.021 | 40.27 | 0.04 |
| **End-to-end (detect-to-PR open)** | **279.71** | **0.28** | **1007.3** | **1.007** |

- Findings detected & fixed per run: **4 detected / 4 fixed** (`server.js` + `src/Comment.jsx`)
- Live API `GET /remediation/metrics/pull-requests` `medianMinutesDetectToPr`: **0.004 min**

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
- `vulnerable-mern` is a compact sample repository; larger repositories scale roughly linearly with file count during SAST/inventory scanning and optional container build verification (disabled here via `SPECTRA_CONTAINERS=off`).
