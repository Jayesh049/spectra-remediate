# Feed fixtures (Phase 2, WP-2.1 and WP-2.3)

Small, fixed copies of the three feeds, so the feed import and the risk engine are tested without the
network. `npm run feeds:import -- --fixtures <this folder>` reads them in the same layout.

| File | What it is |
|---|---|
| `osv/<Ecosystem>/*.json` | Real OSV records, copied unchanged from OSV's exports (osv-vulnerabilities.storage.googleapis.com). Each one covers a case: lodash (GHSA-35jh-r3h4-6jhm), log4j-core (GHSA-jfh8-c2jp-5v3q), pyyaml as both its GHSA and its PYSEC record (same CVE, alias order), a malicious package (MAL-2025-731), a withdrawn record (GHSA-22mf-97vh-x8rw), two version windows (PYSEC-2007-4), one package named three times (GHSA-22jm-4hxw-35jf), Go symbols (GO-2020-0001) and RustSec functions (RUSTSEC-2021-0003). |
| `epss_scores-current.csv` | The EPSS file format with fixture values. The first two rows are the starter kit's sample; the numbers are not real scores. |
| `known_exploited_vulnerabilities.json` | The CISA KEV format. CVE-2021-44228 (Log4Shell) and its dates are real; CVE-2099-0001 is made up. |

OSV data is published under CC-BY 4.0 by the OSV project and the databases it aggregates (GitHub
Advisory Database, PyPA, Go, RustSec). The KEV catalogue is a US Government work in the public domain.
