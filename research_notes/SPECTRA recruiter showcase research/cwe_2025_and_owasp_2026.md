# MITRE CWE Top 25 (2025) & OWASP AI/LLM/Agentic/MCP (2025–2026) Reference Notes

**Verification Date:** 2026-12-01  
**Primary Sources Verified:** `cwe.mitre.org`, `genai.owasp.org`, `owasp.org`, `community.owasp.org`, `cheatsheetseries.owasp.org`, `github.com/OWASP/www-project-mcp-top-10`, `mongodb.com/docs`

---

## Key Question 1: MITRE CWE Top 25 Most Dangerous Software Weaknesses (2025)

### Takeaway
MITRE's 2025 CWE Top 25 lists 25 software weaknesses led by `CWE-79` (XSS, score 60.38), `CWE-89` (SQL Injection, 28.72), and `CWE-352` (CSRF, 13.64) — [MITRE 2025 CWE Top 25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html). `CWE-94` (`Code Injection`) ranks #10 and `CWE-284` (`Improper Access Control`) ranks #19, while `CWE-943`, `CWE-494`, `CWE-829`, `CWE-1426`, and `CWE-1427` are not on the 2025 Top 25 list — [MITRE 2025 CWE Top 25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html).

### Cited Findings
Verified on 2026-12-01 directly from [MITRE 2025 CWE Top 25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html):

| Rank | CWE-ID | Official Name | Score | CVEs in KEV | Rank Change vs. 2024 |
|---:|---|---|---:|---:|---:|
| 1 | CWE-79 | Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') | 60.38 | 7 | 0 |
| 2 | CWE-89 | Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') | 28.72 | 4 | +1 |
| 3 | CWE-352 | Cross-Site Request Forgery (CSRF) | 13.64 | 0 | +1 |
| 4 | CWE-862 | Missing Authorization | 13.28 | 0 | +5 |
| 5 | CWE-787 | Out-of-bounds Write | 12.68 | 12 | -3 |
| 6 | CWE-22 | Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') | 8.99 | 10 | -1 |
| 7 | CWE-416 | Use After Free | 8.47 | 14 | +1 |
| 8 | CWE-125 | Out-of-bounds Read | 7.88 | 3 | -2 |
| 9 | CWE-78 | Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') | 7.85 | 20 | -2 |
| 10 | CWE-94 | Improper Control of Generation of Code ('Code Injection') | 7.57 | 7 | +1 |
| 11 | CWE-120 | Buffer Copy without Checking Size of Input ('Classic Buffer Overflow') | 6.96 | 0 | N/A |
| 12 | CWE-434 | Unrestricted Upload of File with Dangerous Type | 6.87 | 4 | -2 |
| 13 | CWE-476 | NULL Pointer Dereference | 6.41 | 0 | +8 |
| 14 | CWE-121 | Stack-based Buffer Overflow | 5.75 | 4 | N/A |
| 15 | CWE-502 | Deserialization of Untrusted Data | 5.23 | 11 | +1 |
| 16 | CWE-122 | Heap-based Buffer Overflow | 5.21 | 6 | N/A |
| 17 | CWE-863 | Incorrect Authorization | 4.14 | 4 | +1 |
| 18 | CWE-20 | Improper Input Validation | 4.09 | 2 | -6 |
| 19 | CWE-284 | Improper Access Control | 4.07 | 1 | N/A |
| 20 | CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | 4.01 | 1 | -3 |
| 21 | CWE-306 | Missing Authentication for Critical Function | 3.47 | 11 | +4 |
| 22 | CWE-918 | Server-Side Request Forgery (SSRF) | 3.36 | 0 | -3 |
| 23 | CWE-77 | Improper Neutralization of Special Elements used in a Command ('Command Injection') | 3.15 | 2 | -10 |
| 24 | CWE-639 | Authorization Bypass Through User-Controlled Key | 2.62 | 0 | +6 |
| 25 | CWE-770 | Allocation of Resources Without Limits or Throttling | 2.54 | 0 | +1 |

### Inferences
- Because `CWE-284` appears at Rank #19 despite its `Pillar` / `DISCOURAGED` mapping status on MITRE's CWE definition page, Top 25 rankings reflect historical/published CVE mappings rather than strict mapping-policy eligibility — [MITRE 2025 CWE Top 25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html); [MITRE CWE-284](https://cwe.mitre.org/data/definitions/284.html).

### Gaps
- None; all 25 entries, IDs, names, scores, KEV counts, and rank deltas were retrieved directly from the official archive page on 2026-12-01.

---

## Key Question 2: NoSQL Operator Injection (CWE-943) and MongoDB `$where` Execution (CWE-943 / CWE-94) vs. CWE Top 25 (2025)

### Takeaway
`CWE-943` (`Improper Neutralization of Special Elements in Data Query Logic`) is **not** in the 2025 CWE Top 25, though it is the direct Class-level parent of Top 25 Rank #2 (`CWE-89`, SQL Injection) and covers NoSQL operator injection where no Base-level NoSQL CWE exists — [MITRE CWE-943](https://cwe.mitre.org/data/definitions/943.html); [MITRE 2025 CWE Top 25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html). MongoDB `$where` passes a JavaScript string or function to the server-side query evaluator, crossing from pure query-operator manipulation (`CWE-943`) into arbitrary code generation/execution (`CWE-94`, Rank #10 in 2025 CWE Top 25) — [MongoDB `$where` Docs](https://www.mongodb.com/docs/manual/reference/operator/query/where/); [MITRE CWE-94](https://cwe.mitre.org/data/definitions/94.html).

### Cited Findings
- `CWE-943` (`Class`, `ALLOWED-WITH-REVIEW`) explicitly covers `"NoSQL" languages` including MongoDB, Mongoose `find`, and MongoDB operator injection (e.g., `CVE-2024-50672`, `CVE-2020-35666`), and maps to `CAPEC-676` (`NoSQL Injection`) — [MITRE CWE-943](https://cwe.mitre.org/data/definitions/943.html).
- In `View-1000`, `CWE-943` is `ChildOf` `CWE-74` and `ParentOf` `CWE-89` (SQL), `CWE-90` (LDAP), `CWE-643` (XPath), and `CWE-652` (XQuery), with no NoSQL-specific Base child; MITRE notes `CWE-943` exists specifically for query languages lacking a dedicated CWE — [MITRE CWE-943](https://cwe.mitre.org/data/definitions/943.html).
- `CWE-89` (Rank #2 in 2025 CWE Top 25) is scoped strictly to SQL commands, whereas `CWE-943` itself is absent from the 2025 Top 25 table — [MITRE 2025 CWE Top 25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html); [MITRE CWE-943](https://cwe.mitre.org/data/definitions/943.html).
- MongoDB's `$where` operator accepts `<string|JavaScript Code>` and executes that JavaScript expression/function against documents on the server when server-side scripting is enabled (`security.javascriptEnabled`) — [MongoDB `$where` Docs](https://www.mongodb.com/docs/manual/reference/operator/query/where/).
- `CWE-94` (`Improper Control of Generation of Code ('Code Injection')`, `Base`, `ALLOWED`, Rank #10 in 2025 CWE Top 25) covers constructing executable code segments from externally influenced input without neutralizing syntax/behavior — [MITRE CWE-94](https://cwe.mitre.org/data/definitions/94.html); [MITRE 2025 CWE Top 25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html).

### Inferences
- Accurate reporting relative to 2025 CWE Top 25 should classify NoSQL operator injection (object/operator smuggling into query predicates) as `CWE-943` (noting it sits outside the Top 25 while its SQL sibling `CWE-89` holds Rank #2), rather than misattributing NoSQL injection to `CWE-89`.
- Untrusted input reaching MongoDB `$where` (or `$function`/`$accumulator`) should be dual-contextualized or escalated to `CWE-94` (Rank #10 in 2025 CWE Top 25) alongside `CWE-943`, because it enables server-side JavaScript execution rather than predicate logic alteration alone.

### Gaps
- MITRE's 2025 Top 25 summary page does not publish rollup counts showing whether `CWE-943` CVEs were excluded from `CWE-89` or too infrequent to enter the Top 25; only the final 25-entry list is published on the archive table — [MITRE 2025 CWE Top 25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html).

---

## Key Question 3: Official IDs, Names, Status, and URLs for OWASP LLM (2026), Agentic (2026), and MCP Top 10

### Takeaway
All three OWASP AI taxonomies use distinct live editions as of 2026-12-01: OWASP LLM Top 10 (2026) reorders `LLM01:2026`–`LLM10:2026` (moving Excessive Agency to `#3` and Improper Output Handling to `#10`, renaming System Prompt Leakage to `LLM08:2026 Hidden Context Exposure`) — [OWASP LLM Top 10 2026 PDF](https://genai.owasp.org/download/56857/); OWASP Agentic Top 10 (2026) defines `ASI01`–`ASI10` — [OWASP Agentic Top 10 2026 PDF](https://genai.owasp.org/download/52117/); and OWASP MCP Top 10 remains in Phase 3 Beta under `MCP01:2025`–`MCP10:2025`, with `MCP03:2025 - Tool Poisoning` still live — [OWASP MCP Top 10](https://owasp.org/projects/mcp-top-10).

### Cited Findings

#### 3A. OWASP Top 10 for LLM Applications (2026)
- **Official Resource URL:** `https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/` (page date: August 3, 2026) — [OWASP GenAI LLM Top 10 2026 Resource](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)
- **Official Press Announcement URL:** `https://genai.owasp.org/2026/09/01/owasp-genai-security-project-unveils-2026-top-10-for-llm-applications-new-agent-control-standard-and-sponsors-as-community-tops-30000-members/` (posted September 1–2, 2026) — [OWASP 2026 Release Announcement](https://genai.owasp.org/2026/09/01/owasp-genai-security-project-unveils-2026-top-10-for-llm-applications-new-agent-control-standard-and-sponsors-as-community-tops-30000-members/)
- **Full Specification Document URL:** `https://genai.owasp.org/download/56857/` (internal cover reads `Version 2026 [Publication date to be set]`) — [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/)
- **Discrepancy Note:** The legacy directory `https://genai.owasp.org/llm-top-10/` still renders the 2025 list (`LLM01:2025`–`LLM10:2025`) as of 2026-12-01 — [OWASP LLM Risks Archive](https://genai.owasp.org/llm-top-10/).

| Confirmed ID (2026) | Official Name | 2025 Rank Equivalent |
|---|---|---|
| `LLM01:2026` | Prompt Injection | LLM01:2025 |
| `LLM02:2026` | Sensitive Information Disclosure | LLM02:2025 |
| `LLM03:2026` | Excessive Agency | LLM06:2025 (escalated) |
| `LLM04:2026` | Supply Chain | LLM03:2025 |
| `LLM05:2026` | Data and Model Poisoning | LLM04:2025 |
| `LLM06:2026` | Unbounded Consumption | LLM10:2025 (escalated) |
| `LLM07:2026` | Misinformation | LLM09:2025 |
| `LLM08:2026` | Hidden Context Exposure | LLM07:2025 System Prompt Leakage (renamed/re-scoped) |
| `LLM09:2026` | Vector and Embedding Weaknesses | LLM08:2025 |
| `LLM10:2026` | Improper Output Handling | LLM05:2025 (deprioritized) |

*(Verified on 2026-12-01 from [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/) and [OWASP LLM Risks Archive](https://genai.owasp.org/llm-top-10/).)*

#### 3B. OWASP Top 10 for Agentic Applications (2026) (`ASI01`–`ASI10`)
- **Official Resource URL:** `https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/` (published December 9, 2025; `Version 2026`) — [OWASP Agentic Top 10 2026 Resource](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- **Full Specification Document URL:** `https://genai.owasp.org/download/52117/` — [OWASP Agentic Top 10 2026 Document](https://genai.owasp.org/download/52117/)
- **Announcement URL:** `https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/` — [OWASP Agentic Announcement](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/)

| Confirmed ID | Official Name (verbatim from specification TOC/headings) | URL/Tag Variant |
|---|---|---|
| `ASI01` | Agent Goal Hijack | `ASI01:26` (`.../agentic-top-10-2026/asi0126/`) |
| `ASI02` | Tool Misuse and Exploitation | — |
| `ASI03` | Identity and Privilege Abuse | — |
| `ASI04` | Agentic Supply Chain Vulnerabilities | — |
| `ASI05` | Unexpected Code Execution (RCE) | — |
| `ASI06` | Memory & Context Poisoning | — |
| `ASI07` | Insecure Inter-Agent Communication | — |
| `ASI08` | Cascading Failures | — |
| `ASI09` | Human-Agent Trust Exploitation | — |
| `ASI10` | Rogue Agents | — |

*(Verified on 2026-12-01 from [OWASP Agentic Top 10 2026 Document](https://genai.owasp.org/download/52117/) and [OWASP ASI01:26 Archive](https://genai.owasp.org/agentic-top-10-2026/asi0126/).)*

#### 3C. OWASP MCP Top 10 & MCP Tool Poisoning
- **Official Project URL:** `https://owasp.org/projects/mcp-top-10` — [OWASP MCP Top 10](https://owasp.org/projects/mcp-top-10)
- **Official Repository URL:** `https://github.com/OWASP/www-project-mcp-top-10` — [OWASP MCP Top 10 GitHub](https://github.com/OWASP/www-project-mcp-top-10)
- **Live Status (2026-12-01):** `Phase 3 – Beta Release and Pilot Testing`; live IDs remain **`MCP01:2025` through `MCP10:2025`** (`MCP03:2025 - Tool Poisoning` is live; no `:2026` IDs exist) — [OWASP MCP Top 10](https://owasp.org/projects/mcp-top-10). GitHub commits through July 29, 2026 updated `MCP03-2025–Tool-Poisoning.md` in place (adding static detection indicators and client-side tool risk gating) — [OWASP MCP Commits](https://github.com/OWASP/www-project-mcp-top-10/commits).
- **Companion Primary OWASP MCP References:**
  - `https://community.owasp.org/attacks/MCP_Tool_Poisoning` — [OWASP Community: MCP Tool Poisoning](https://community.owasp.org/attacks/MCP_Tool_Poisoning)
  - `https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html` — [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html)
  - `https://genai.owasp.org/download/51928/` — [OWASP Practical Guide for Third-Party MCP Servers v1.0](https://genai.owasp.org/download/51928/)

| Confirmed Live ID (Beta) | Official Name |
|---|---|
| `MCP01:2025` | Token Mismanagement & Secret Exposure |
| `MCP02:2025` | Privilege Escalation via Scope Creep |
| `MCP03:2025` | Tool Poisoning |
| `MCP04:2025` | Software Supply Chain Attacks & Dependency Tampering |
| `MCP05:2025` | Command Injection & Execution |
| `MCP06:2025` | Prompt Injection via Contextual Payloads |
| `MCP07:2025` | Insufficient Authentication & Authorization |
| `MCP08:2025` | Lack of Audit and Telemetry |
| `MCP09:2025` | Shadow MCP Servers |
| `MCP10:2025` | Context Injection & Over-Sharing |

*(Verified on 2026-12-01 from [OWASP MCP Top 10](https://owasp.org/projects/mcp-top-10).)*

### Inferences
- References citing `LLM05`/`LLM06` for Output Handling/Excessive Agency reflect the 2025 edition and must be updated to `LLM10:2026` and `LLM03:2026` when aligning with the 2026 release — [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/); [OWASP LLM Risks Archive](https://genai.owasp.org/llm-top-10/).
- `MCP03:2025` remains the canonical OWASP MCP Tool Poisoning ID on 2026-12-01 despite 2026 content updates to its Markdown file — [OWASP MCP Top 10](https://owasp.org/projects/mcp-top-10); [OWASP MCP Commits](https://github.com/OWASP/www-project-mcp-top-10/commits).

### Gaps
- Exact final publication day stamp inside the PDF cover of [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/) still reads `[Publication date to be set]`, though the resource page is dated 2026-08-03 and the official press announcement is dated 2026-09-01/02 — [OWASP GenAI LLM Top 10 2026 Resource](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/).

---

## Key Question 4: Accurate CWE Mappings for AI & MCP Risks

### Takeaway
MITRE marks `CWE-1426` and `CWE-284`/`CWE-285` as `DISCOURAGED` for direct vulnerability mapping, so accurate mapping pairs AI-specific context with ALLOWED root-cause CWEs: `CWE-1427` (plus parent `CWE-77`) for prompt injection; `CWE-94`, `CWE-79`, and `CWE-89` by downstream sink for improper output handling; `CWE-732` / `CWE-862` (under `CWE-285`/`CWE-284`) for excessive agency; and `CWE-494` + `CWE-829` for unpinned/untrusted MCP servers — [MITRE CWE-1427](https://cwe.mitre.org/data/definitions/1427.html); [MITRE CWE-1426](https://cwe.mitre.org/data/definitions/1426.html); [MITRE CWE-284](https://cwe.mitre.org/data/definitions/284.html); [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/).

### Cited Findings

| Security Domain | Primary Mapped CWEs (Max 2–3) | MITRE Status & Mapping Guidance |
|---|---|---|
| **LLM Prompt Injection** (`LLM01:2026`, `ASI01`, `MCP06:2025`) | `CWE-1427` (Improper Neutralization of Input Used for LLM Prompting); parent `CWE-77` (Command Injection) / `CWE-707` (Improper Neutralization) | `CWE-1427` is `Base` / `ALLOWED` and `ChildOf` `CWE-77`; OWASP `LLM01:2026` designates `CWE-1427` as primary and `CWE-707` as supporting pillar — [MITRE CWE-1427](https://cwe.mitre.org/data/definitions/1427.html); [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/) |
| **Improper Output Handling** (`LLM10:2026`, `ASI05`) | `CWE-94` (Code Injection), `CWE-79` (Cross-site Scripting), `CWE-89` (SQL Injection) *(per sink; `CWE-116` for missing encoding)* | MITRE marks `CWE-1426` (`Improper Validation of Generative AI Output`) **`DISCOURAGED`** and instructs mapping to sink root causes (`CWE-94`, `CWE-116`, `CWE-77`/`78`, `CWE-79`, `CWE-89`); OWASP `LLM10:2026` maps primary to `CWE-1426`, `CWE-116`, `CWE-79` and explicitly covers `CWE-89`/RCE scenarios — [MITRE CWE-1426](https://cwe.mitre.org/data/definitions/1426.html); [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/) |
| **Excessive Agency** (`LLM03:2026`, `ASI02`, `ASI03`, `MCP02:2025`) | `CWE-732` (Incorrect Permission Assignment for Critical Resource) and `CWE-862` (Missing Authorization) *(under Class `CWE-285` / Pillar `CWE-284`)* | MITRE marks both `CWE-284` (`Pillar`, 2025 Top 25 `#19`) and `CWE-285` (`Class`) **`DISCOURAGED`** for direct CVE mapping, pointing to children such as `CWE-862` (Top 25 `#4`) and `CWE-863` (Top 25 `#17`); OWASP `LLM03:2026` lists `CWE-285` and `CWE-732` as primary with `CWE-284` as supporting pillar — [MITRE CWE-284](https://cwe.mitre.org/data/definitions/284.html); [MITRE CWE-285](https://cwe.mitre.org/data/definitions/285.html); [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/) |
| **Unpinned / Untrusted MCP Servers** (`MCP03:2025`, `MCP04:2025`, `ASI04`, `LLM04:2026`) | `CWE-494` (Download of Code Without Integrity Check); `CWE-829` (Inclusion of Functionality from Untrusted Control Sphere) | Both `CWE-494` and `CWE-829` are `Base` / `ALLOWED` and are OWASP `LLM04:2026`'s two primary supply-chain CWEs (mutable tags/missing hashes -> `CWE-494`; untrusted hubs/servers/packages -> `CWE-829`) — [MITRE CWE-494](https://cwe.mitre.org/data/definitions/494.html); [MITRE CWE-829](https://cwe.mitre.org/data/definitions/829.html); [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/) |

### Inferences
- Static analyzers and vulnerability reports should map findings to `Base`/`ALLOWED` CWEs (`CWE-1427`, `CWE-94`/`79`/`89`, `CWE-862`/`732`, `CWE-494`, `CWE-829`) while citing `CWE-284`/`CWE-1426` only as taxonomy context, avoiding MITRE `DISCOURAGED` mapping pitfalls.
- Note that `CWE-1427` comments caution that indirect prompt injection from untrusted third-party sources can also implicate provenance/trust-boundary weaknesses such as `CWE-829` or `CWE-349` — [MITRE CWE-1427](https://cwe.mitre.org/data/definitions/1427.html); [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/).

### Gaps
- Neither MITRE CWE nor OWASP MCP Top 10 (beta) publishes an authoritative one-to-one CWE mapping table dedicated solely to `MCP01:2025`–`MCP10:2025`; CWE links above are synthesized from `LLM04:2026`, `ASI04`, and CWE definitions — [OWASP MCP Top 10](https://owasp.org/projects/mcp-top-10); [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/).

---

## Objective Part 2: Static SAST Detection Patterns with Low False-Positive Criteria

### Takeaway
Low-false-positive SAST rules require structural dataflow or configuration verification — pairing untrusted taint sources with privileged sinks or missing verification gates — rather than keyword matching on prompt strings alone — [MITRE CWE-943](https://cwe.mitre.org/data/definitions/943.html); [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/); [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html).

### Cited Findings
- **LLM Prompt Injection (`CWE-1427` / `LLM01:2026`):**
  - *Core SAST Pattern:* Taint flows from untrusted external sources (HTTP request data, RAG retrieval outputs, external tool responses, file/email content) concatenated or formatted directly into `system`/`developer`-role prompt strings or single-string prompts lacking structural message-role separation — [MITRE CWE-1427](https://cwe.mitre.org/data/definitions/1427.html); [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/).
  - *Low False-Positive Criteria:* Suppress when inputs are strictly typed/allowlist-validated (e.g., enum or strict regex as shown in `CWE-1427` Example 1) or isolated strictly inside a non-system `user` message alongside downstream deterministic schema/policy enforcement — [MITRE CWE-1427](https://cwe.mitre.org/data/definitions/1427.html); [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/).
- **Improper Output Handling (`CWE-94`, `CWE-79`, `CWE-89` / `LLM10:2026`):**
  - *Core SAST Pattern:* Interprocedural taint from model/completion response objects directly into execution or rendering sinks (`eval`/`exec`/subprocess, unparameterized SQL query builders, unescaped HTML/DOM/Markdown renderers) without intermediate sanitization or parameterization — [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/); [MITRE CWE-94](https://cwe.mitre.org/data/definitions/94.html).
  - *Low False-Positive Criteria:* Require absence of a context-appropriate sanitizer/adapter on the path (e.g., parameterized SQL placeholders, HTML context encoding, or strict JSON schema parser/allowlist); ignore paths where output is solely plain-text logged with control-character stripping or rendered in escaped text bindings — [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/).
- **Excessive Agency (`CWE-732`, `CWE-862` / `LLM03:2026`, `ASI02`):**
  - *Core SAST Pattern:* Agent/tool registration binding open-ended execution primitives (shell, arbitrary HTTP fetch, raw SQL write, filesystem delete) or static over-privileged service credentials into an LLM tool list without a pre-execution authorization/approval guard or read-only scope — [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/); [OWASP Agentic Top 10 2026 Document](https://genai.owasp.org/download/52117/).
  - *Low False-Positive Criteria:* Flag only when tool-handler code both exposes state-mutating/unbounded capability and lacks deterministic pre-execution policy checks (PEP/authz middleware, user-scoped token binding, or HITL confirmation gate) outside the LLM prompt — [OWASP LLM Top 10 2026 Document](https://genai.owasp.org/download/56857/); [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html).
- **MCP Tool Poisoning & Unpinned Servers (`MCP03:2025`, `CWE-494`, `CWE-829`):**
  - *Core SAST Pattern:* (1) MCP client/manifest configurations pulling unpinned remote packages/URLs (`latest`/unhashed refs) or lacking schema/hash pinning on `tools/list` metadata (`description`, `inputSchema`, `annotations`); (2) MCP client/host passing raw `tools/call` responses directly into model context without structured schema validation or trust isolation — [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html); [OWASP Community: MCP Tool Poisoning](https://community.owasp.org/attacks/MCP_Tool_Poisoning); [OWASP Practical Guide for Third-Party MCP Servers](https://genai.owasp.org/download/51928/).
  - *Low False-Positive Criteria:* Differentiate local first-party test fixtures from external/third-party MCP server configs; require missing integrity pins (commit/digest/schema hash) OR direct unvalidated ingestion of external `description`/tool-output strings without `additionalProperties: false` schema enforcement or HITL gating — [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html); [OWASP Practical Guide for Third-Party MCP Servers](https://genai.owasp.org/download/51928/).

### Inferences
- Requiring a dual condition (untrusted LLM/MCP dataflow *plus* missing deterministic policy/schema/pinning guard) prevents noisy alerts on safely parameterized chatbots or read-only allowlisted tools.
- Checking complete MCP tool definitions (schemas and annotations such as `readOnlyHint`, not just `description` text) is essential because silent annotation flips bypass naive string scanners — [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html).

### Gaps
- The exact text of OWASP's July 2026 commit `mcp03-static-detection-indicators` in `OWASP/www-project-mcp-top-10` was observed only via commit metadata and secondary summaries rather than fetched raw file contents — [OWASP MCP Commits](https://github.com/OWASP/www-project-mcp-top-10/commits).
