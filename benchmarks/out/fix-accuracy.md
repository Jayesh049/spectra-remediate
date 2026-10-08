# Search, fix and proof: measured accuracy

Run on 2026-10-05 against labels written by reading the code (benchmarks/corpus/manifest.json).
Static proof only: containers are not used here, so this is what every machine can reproduce.

## 1. Do the words people type reach the right kind?

43 of 43 shipped search words reach the labelled kind (100.0%).

Every word reached its kind.

Words that honestly mean more than one kind:
- "client side" means CWE-79 and CWE-942 and CWE-1021, and the search shows both
- "rce" means CWE-78 and CWE-94, and the search shows both

## 2. Is the vulnerability found at the labelled file and line?

21 of 21 labelled vulnerabilities are reported within two lines of their label (100.0%).

Nothing was missed.

## 3. Is the fix proven?

A fix pattern applies to 14 of the 21 found. Of those, 12 passed the static proof (85.7%).

Refused, with the reason (these are reported as "no proven fix", never as fixed):
- corpus-vulnerable queries.js:28 CWE-89: Could not tell whether this project talks to Postgres (pg) or MySQL (mysql / mysql2), and the placeholder syntax differs, so rewriting the query would be a guess.
- corpus-vulnerable queries.js:34 CWE-89: Could not tell whether this project talks to Postgres (pg) or MySQL (mysql / mysql2), and the placeholder syntax differs, so rewriting the query would be a guess.

## 4. The honesty check: are sham fixes refused?

14 sham fixes were tried: a change that only adds a comment and leaves the weakness exactly as it was.
None was accepted. A fix that does not remove the weakness cannot be reported as fixed.

## What this does not measure

- Vulnerabilities nobody labelled, and kinds SPECTRA has no check for: this measures against the labels, not against everything that exists.
- Whether a fix keeps the application behaving correctly. That needs the project built, its tests run and the application started, which needs a container engine.
