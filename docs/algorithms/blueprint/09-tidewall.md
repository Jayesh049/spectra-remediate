# 09 · TIDEWALL

**Collateral-safe adaptive edge shield.** Stage: Edge · Shield · apps/shield-worker · extends: ShieldEngine (regex, threshold 80, rate burst)

Replaces the fixed threshold-and-counter shield with a per-actor threat score that rises with evidence and decays with time, and measures how many distinct identities sit behind an address before blocking it. A corporate gateway with a thousand users is never blocked; the attacking session behind it is. Responses are graduated, every block expires on its own, every block is a change record with an undo, and a kill switch lifts everything. TC-SHIELD-001 stays green, and a new TC-SHIELD-002 adds the attacker who shares an address with safe users.

## How it works

![TIDEWALL working diagram](diagrams/d9.svg)

*TIDEWALL: a decaying threat score per actor and an identity count per IP choose a graduated, expiring response; protected targets are checked first and every block is recorded with its undo.*

## Working, step by step

1. At the edge (Worker plus Durable Object per tenant) collect request metadata and evidence: signature hits from the existing pack (+25), probing verdicts pushed down from ROUTE-PULSE (+40), authentication-failure bursts (+15), rate bursts (+10); allow-listed actors score nothing.
2. Threat score per actor key: S ← S · e^(−λΔt) + Σ weights, with λ = ln 2 / 15 min, so evidence fades unless it keeps arriving.
3. Identity count per address: a HyperLogLog sketch of session cookies, authenticated principals and TLS fingerprints over a sliding hour gives N̂, the estimated number of distinct identities behind the address.
4. Response ladder: S ≥ 80 and N̂ ≤ 3 → temporary address block (15 min, exponential back-off, 24 h cap, always with an expiry). S ≥ 80 and N̂ > 3 → block the session or principal only and throttle the address to its baseline rate. S ≥ 50 → challenge or slow down that actor key. A permanent block needs a SEAL approval and still carries an expiry.
5. Protected targets are checked before any step: the allow-list, health checkers, the tenant’s own egress addresses and any address whose N̂ exceeds the cap; a rule that would hit one is refused and a human is paged.
6. Every block is a change record (reason, S, N̂, expiry) with a one-call undo; the kill switch lifts all blocks within one propagation cycle; blocks that expired during an outage are swept on restart. A human unblock lowers that signature’s weight for the tenant, within bounds.

## Inputs → outputs

| Inputs | Outputs |
| --- | --- |
| Edge request metadata | Graduated, expiring responses |
| Signature pack and ROUTE-PULSE verdicts | Change records with undo |
| Allow-lists and protected targets per tenant | Identity counts per address (shared with ROUTE-PULSE) |

## Plugs into

- `apps/shield-worker/src/engine.ts (score, sketch, ladder)`
- `Durable Object state per tenant`
- `Phase 6 firewall adapter`
- `SEAL for permanent blocks`

## Guarantees

- Zero collateral by construction: a shared address is never blocked outright
- Everything expires; everything has an undo; one kill switch
- Fails open at the edge if the scoring store is unreachable (per-tenant choice)
- Audited to the change-record level

## Proves itself by

- TC-SHIELD-001: 1,000 safe addresses allowed, 1 attacker blocked, zero collateral
- TC-SHIELD-002: attacker behind a shared address → session-level block, 0 safe users blocked
- Block decision under 5 ms at the edge; expiry and undo 100 % in tests

## What is original here

A decaying evidence score combined with a cardinality sketch per address, so the response is chosen by (score, identities) rather than by score alone. The building blocks are standard and well understood; the algorithm is this specific composition and its decision rules, designed for SPECTRA’s evidence-first, fail-closed, human-reviewed pipeline.
