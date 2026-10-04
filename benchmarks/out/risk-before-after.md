# Risk v1 against risk v2

Generated 2026-10-02T02:57:01.670Z. Exploit feeds: real EPSS and KEV copies from feeds:import. Advisory snapshot: 320398 advisories, 2026-09-27T15:13:25.501Z.

A proxy for the exit gate, not the gate: these are deliberately vulnerable applications, reachability (WP-2.2) is not built so dependency reach is unknown, and exposure is estimated from the code.

"Look at now" is Act plus Attend under v2, against the critical and high band under v1. Findings only the analyzers create have no v1 score and are counted separately.

| Project | v1 critical+high | v1 by severity | Act | Attend | Track* | Track | Look at now | Reduction | Analyzer-only (Act+Attend) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| benchmark-java | 4 | 1299 | 0 | 0 | 860 | 1741 | 0 | 100% | 0 (0) |
| nodegoat | 121 | 123 | 1 | 26 | 22 | 150 | 27 | 78% | 0 (0) |
| dvwa | 31 | 72 | 0 | 1 | 45 | 26 | 1 | 97% | 0 (0) |
| railsgoat | 38 | 41 | 0 | 11 | 12 | 70 | 11 | 71% | 0 (0) |
| pygoat | 83 | 91 | 1 | 21 | 15 | 204 | 22 | 73% | 0 (0) |
| dvcsharp-api | 5 | 8 | 0 | 4 | 1 | 15 | 4 | 20% | 12 (0) |
| go-test-bench | 21 | 30 | 1 | 6 | 16 | 43 | 7 | 67% | 0 (0) |
| mutillidae | 30 | 105 | 0 | 1 | 36 | 72 | 1 | 97% | 0 (0) |
| go-dvwa | 15 | 19 | 1 | 6 | 7 | 30 | 7 | 53% | 0 (0) |
| juice-shop | 645 | 677 | 0 | 17 | 636 | 47 | 17 | 97% | 1 (0) |
| vulnerable-mern | 2 | 4 | 0 | 2 | 0 | 3 | 2 | 0% | 0 (0) |
| vulnerable-mean | 1 | 2 | 0 | 1 | 0 | 2 | 1 | 0% | 0 (0) |
| vulnerable-dotnet | 0 | 1 | 0 | 0 | 0 | 1 | 0 | n/a | 0 (0) |
| benchmark-corpus | 10 | 14 | 0 | 7 | 4 | 3 | 7 | 30% | 0 (0) |
| **Total** | **1006** | **2486** | **4** | **103** | **1654** | **2407** | **107** | **89%** | **13 (0)** |
