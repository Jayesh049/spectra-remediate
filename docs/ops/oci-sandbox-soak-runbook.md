# Live OCI / container sandbox soak (Phase 2 stub)

**Status:** engineering runbook stub — does **not** claim Phase 2 **built**. Hostile FakeSandbox proofs (`T-P2-SBX-01…06`) pass in CI; live OCI prepare/verify remains ops.

## Eng already proved

| Proof | Where |
|---|---|
| Hostile containment path | `apps/api/test/sandbox-hostile.test.ts` (`SPECTRA_SANDBOX_DRIVER=fake`) |
| Flag contracts | `OciSandboxDriver.prepareFlags` / `verifyFlags` in `apps/api/src/verification/sandboxDriver.ts` |
| Twin refuse on verify fail | `fix-attempt-twin.test.ts` / `alg-twin-run.test.ts` |

## Partner / ops soak (follow-up evidence recommended)

1. Set `SPECTRA_SANDBOX_DRIVER=oci` (or `docker` / `podman`) on a worker with a container engine.
2. Confirm prepare can reach `spectra-pkg-cache` network only; verify uses `--network=none`.
3. Run a known-good fix attempt end-to-end (prepare → verify → twin).
4. Run a hostile project (network egress attempt, secret read) and confirm verify fails without leaking host secrets.
5. Record soak transcript (driver version, image digests, pass/fail) — never store registry credentials in SPECTRA logs.

## Honesty

After the soak, record prepare/verify + artifact path in `evals/phase2-closeout/partner-measurements.json` and run `npm run eval:phase2-closeout:partner`.

Phase 2 is **Built** (human scorecard 2026-12-06). Blind review, customers, and this soak remain follow-up evidence only. Scorecard: phase-gates-status.md.
