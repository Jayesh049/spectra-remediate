# Fix-Acceptance Evaluation Funnel

Run on 2026-12-01 against hand-labelled corpora (`benchmarks/corpus/manifest.json`) and real runtime test suites.

Reproduce:

```bash
npm run bench:fix-accuracy
```

## Funnel Summary

| Stage | Measured | Result |
|---|---:|---|
| 1. Search alias resolution | 43 / 43 | 100.0% |
| 2. Labelled findings detected | 21 / 21 | 100.0% (0 FPs on fully labelled files) |
| 3. Fix adapter applicable vs. unsupported | 14 applicable / 7 no adapter | 7 stayed open (never faked) |
| 4. Static proof (`proveStatically`) passed | 12 / 14 | 85.7% re-scan clean & well-formed |
| 5a. `node --check` on fixed JS files | 5 / 5 | 100.0% |
| 5b. `vulnerable-mern` HTTP + NoSQL suite | 5 / 5 | passed: 3 functional + 2 NoSQL attack checks passed on fixed server.js |
| 5c. `DotNetSecurityLab` xUnit suite | 36 / 36 | passed: 36/36 xUnit security & functional tests passed |
| 6. Sham comment-only fix rejection | 14 / 14 | 0 wrongly accepted |

## 1. Search words to kind

43 of 43 shipped search words reach the labelled kind (100.0%).

Every word reached its kind.

Words that honestly mean more than one kind:
- "client side" means CWE-79 and CWE-942 and CWE-1021, and the search shows both
- "rce" means CWE-78 and CWE-94, and the search shows both

## 2. Detection vs. labels

21 of 21 labelled vulnerabilities are reported within two lines of their label (100.0%); 0 false positive(s) on `fullyLabelled` files.

Nothing was missed.

## 3. Fixable vs. refused (with reasons)

An automatic remediation adapter applies to 14 of the 21 detected vulnerabilities; 7 have no adapter yet and remain open for human review.

No adapter yet (kept open):
- corpus-vulnerable app.py:18 CWE-89 (detected by SAST rules only; no deterministic remediation adapter)
- corpus-vulnerable app.py:27 CWE-89 (detected by SAST rules only; no deterministic remediation adapter)
- corpus-vulnerable app.py:35 CWE-78 (detected by SAST rules only; no deterministic remediation adapter)
- corpus-vulnerable app.py:43 CWE-78 (detected by SAST rules only; no deterministic remediation adapter)
- corpus-vulnerable app.py:51 CWE-22 (detected by SAST rules only; no deterministic remediation adapter)
- corpus-vulnerable app.py:58 CWE-918 (detected by SAST rules only; no deterministic remediation adapter)
- corpus-vulnerable app.py:65 CWE-502 (detected by SAST rules only; no deterministic remediation adapter)

Refused by guards or static proof:
- corpus-vulnerable queries.js:28 CWE-89: Could not tell whether this project talks to Postgres (pg) or MySQL (mysql / mysql2), and the placeholder syntax differs, so rewriting the query would be a guess.
- corpus-vulnerable queries.js:34 CWE-89: Could not tell whether this project talks to Postgres (pg) or MySQL (mysql / mysql2), and the placeholder syntax differs, so rewriting the query would be a guess.

## 4. Real execution & test verification

- `node --check` syntax verification on fixed JS files: **5/5**
- Live `vulnerable-mern` Express + NoSQL mock test run on SPECTRA-fixed `server.js`: **passed** (3 functional + 2 NoSQL attack checks passed on fixed server.js)
- `labs/DotNetSecurityLab` xUnit suite (`dotnet test /p:NuGetAudit=false`): **passed** (36/36 xUnit security & functional tests passed)

## 5. Honesty check: sham fixes rejected

14 sham fixes were tried (comment-only edits leaving the weakness intact); **0** accepted.

## What this does not measure

- Unlabelled vulnerabilities outside `benchmarks/corpus/manifest.json` or stacks without adapters yet.
- Live developer PR merge rate without edits (`accepted_without_edits` / `uneditedMergeRate`), which is measured separately on real GitHub PRs via `GET /remediation/metrics/pull-requests`.
