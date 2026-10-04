# SPECTRA real-time defensive engine

SPECTRA observes an authorised application, explains what it found, and proposes a fix. It never
writes customer `src/`. The engine is original: the reverse proxy, the ASP.NET observer, the
analyzer contract, the .NET semantics extractor (Roslyn as the compiler API only), the lab and
the tests are all self-written.

## Stages

```
observe -> normalize -> context -> detect -> evidence -> confidence
        -> verify (optional, allow-listed) -> risk -> remediate -> revalidate -> state
```

Passive analysis (`SecurityPipeline.passive`) never sends a probe. Controlled verification
(`SecurityPipeline.verify` / `IWeaknessAnalyzer.confirmSafely`) sends only benign, bounded
requests to hosts on `SPECTRA_AUTHORIZED_HOSTS` (localhost by default) and stores enough of the
exchange to reproduce the result. A finding is `resolved` only after build, functional tests,
security re-check and regression all pass.

## Modules

| Area | Path |
| --- | --- |
| Shared models and pipeline | `apps/api/src/security-core/` |
| Analyzer contract + registry | `apps/api/src/analyzers/` |
| Traffic proxy, redaction, SSE | `apps/api/src/traffic/` |
| .NET semantics adapter | `apps/api/src/analyzers/dotnet/` |
| Post-fix verification | `apps/api/src/verification/` |
| ASP.NET observer | `apps/dotnet-observer/` |
| Roslyn extractor | `apps/dotnet-semantics/` |
| .NET lab | `labs/DotNetSecurityLab/` |
| Angular lab | `labs/AngularSecurityLab/` |
| Live dashboard | `apps/web/src/app/live/` |
| Finding detail | `apps/web/src/app/security/findings/[id]/` |
| Python lab scorer + C# CFG | `benchmarks/dotnet_lab_score.py` (`apps/ml-python` tree-sitter when installed) |

A new weakness class is one file under `apps/api/src/analyzers/` plus one `.register(...)` line in
`buildDefaultRegistry`. Analyzers reuse the existing taint / pattern rules when those already
name the sink; they add semantics-based checks when the weakness is a missing control
(`[Authorize]`, ownership, configuration, TargetFramework EOL).

## Finding store

Lifecycle, origin, evidence, root cause and impact live on `spectra.scan_findings` (migration
`0006_security_core.sql` and later). The older `status` column is kept in step so the Security
page and Phase 1 tests stay valid. The legacy `findings` / Upload / Downloads flow is untouched.

## Honesty

- IMPLEMENTED - NOT YET VERIFIED until a test or a lab run has executed.
- MANUAL VERIFICATION REQUIRED when automation cannot decide (HTTPS listen with a dev cert, a
  stored-procedure module without SQL Server).
- WORKING / RESOLVED / VERIFIED only after execution.
- Dependency intelligence is the OSV snapshot's `generatedAt`. "Checked against current
  intelligence" is only claimed when `osv:refresh` ran in that session (`SPECTRA_OSV_REFRESHED=1`).
