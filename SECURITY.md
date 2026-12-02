# Security policy

SPECTRA Remediate is a security tool, so reports about its own security are welcome.

## Reporting a vulnerability

Please report it privately, not in a public issue: use **Report a vulnerability** on this repository's [Security tab](https://github.com/Jayesh049/spectra-remediate/security).

Say what you found, how to reproduce it, and what an attacker could do with it. This is a one-person project; I aim to reply within a week and will credit you in the fix unless you prefer otherwise.

## Scope

In scope:

- The code in this repository, on the `main` branch (the only supported version).
- The live demo ([site](https://spectra-remediate-site.onrender.com), console and API on Render), for manual, non-destructive testing.

Please do not:

- Run automated scanners or load tests against the live demo. It runs on free hosting and is shared by everyone who tries it.
- Read, change or delete data that is not yours.

Not a vulnerability: the code in `samples/`, `labs/` and `benchmarks/corpus/` is vulnerable on purpose. It is what SPECTRA is tested against.

## How SPECTRA protects itself

The [threat model](docs/security/agent-threat-model.md) lists the threats to SPECTRA itself (prompt injection in scanned code, secrets sent to a model, unsafe edits, GitHub abuse, cross-tenant leaks, malicious archives, SSRF, container escape), the control in the code for each, and the risks that remain.
