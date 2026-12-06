# Synthetic training fixtures (demo only)

Peer pattern: Semgrep/Snyk publish **demo** vulnerable apps and example scorecards that are clearly labelled non-production.

SPECTRA keeps real partner packs blank (`evals/*/partner-measurements.json`, gitignored fills). For training/UI demos only, use:

| Example file | Phase | Rule |
|---|---|---|
| `evals/phase2-closeout/partner-measurements.example.json` | 2 | `meta.synthetic: true` |
| `evals/pulse-soak/partner-measurements.example.json` | 3 | same |
| `evals/agent-adoption/partner-measurements.example.json` | 5 | same |
| `evals/compression/partner-measurements.example.json` | 4 | same |

## Rules

1. **Never** copy example files over `partner-measurements.json` and claim exit.
2. Examples must keep any claim fields false / non-exit; scoring CLIs that read only `partner-measurements.json` stay incomplete.
3. Do **not** set `partnerExitClaim: true` anywhere from these files.
4. Worksheet judgments remain partner-filled; do not invent blind/dual reviews into `out/worksheets/`.

Training loop: read example → run harness against blank real file → confirm `exitClaim: false` / `MISSING.md`.
