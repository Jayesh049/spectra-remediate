# 06 · QUARANTINE-GATE

**Provenance-tagged LLM gateway defence.** Stage: Triage · Explain · Agent · Phase 2 · WP-2.4, Phase 5 · WP-5.5 · extends: packages/ai-core provider wrapper, ai-triage

Every model call for triage, explanations, incident summaries and the Phase 5 agent passes through one gate. The gate knows where every span of text came from, redacts secrets and personal data, scores each untrusted span for how much it looks like instructions, neutralises what scores high, wraps the rest as data, plants canary tokens, validates the reply against a schema and accounts for every token. Instructions hidden in code comments, dependency names, alert fields or ticket text cannot steer the model, and if the model follows them anyway the canary proves it and the call is thrown away.

## How it works

![QUARANTINE-GATE working diagram](diagrams/d6.svg)

*QUARANTINE-GATE: every span is tagged by provenance, redacted, scored for instruction-likelihood, neutralised, wrapped as data with canaries, and the reply is validated before use.*

## Working, step by step

1. Inputs arrive as typed spans with provenance: trusted (system, operator) or untrusted (finding, code, dependency, ticket, traffic). Untrusted spans never concatenate into the instruction channel.
2. Redact with the 24 secret detectors plus personal-data patterns; values become typed placeholders such as «SECRET:aws-key#3» and the reverse map stays on the server.
3. Score instruction-likelihood s per span: imperatives aimed at the model, role claims (“system:”, “ignore previous”), tool-call syntax, directives inside code fences, homoglyphs and zero-width characters, base64 blobs.
4. s ≥ 0.9: the span is replaced by a stub and the finding is flagged as a prompt-injection attempt (a new rule). 0.6 ≤ s < 0.9: directive lines are quoted, zero-width characters stripped, and the span goes into a data envelope with a notice. Below 0.6: data envelope only.
5. Assemble the call: trusted instruction channel, data envelope, versioned prompt, two canaries (one the model must not reveal, one inside the data to detect “the model followed the data”).
6. Validate the reply: a leaked canary rejects it; a schema failure retries once with stricter instructions, then fails closed so the heuristic path continues. Tokens, cost, latency, prompt version and model go to the audit chain; a tenant budget per day fails closed when exceeded.

## Inputs → outputs

| Inputs | Outputs |
| --- | --- |
| Spans with provenance from triage, explain, summaries, agent | Schema-valid typed result or a fail-closed signal |
| Secret and PII detectors | Prompt-injection findings |
| Versioned prompts and schemas | Audit rows: tokens, cost, latency, version |

## Plugs into

- `packages/ai-core (gateway in front of the provider)`
- `packages/ai-triage (triage, explain)`
- `Phase 5 agent loop and Phase 4 summaries`
- `apps/api audit chain`

## Guarantees

- Fail-closed: upload → scan → fixed ZIP works with no model
- No secret leaves the tenant unredacted
- No untrusted span reaches the instruction channel
- Every call replayable from its audit row

## Proves itself by

- Prompt-injection suite passes 100 % (Phase 2 and Phase 5 gates)
- No credential appears in any model call (T-P6-SEC-03-style test)
- Schema-valid replies ≥ 99 %

## What is original here

Provenance spans with a per-span instruction-likelihood score and a graduated response, plus a double canary that detects both leakage and obedience to data. The building blocks are standard and well understood; the algorithm is this specific composition and its decision rules, designed for SPECTRA’s evidence-first, fail-closed, human-reviewed pipeline.
