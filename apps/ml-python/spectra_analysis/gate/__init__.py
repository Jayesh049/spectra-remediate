"""QUARANTINE-GATE (algorithm 06, P1, 13 October 2026): the LLM gate's logic, in Python.

Every model call SPECTRA makes passes through this gate. The text that goes to a model arrives as
spans, each tagged with where it came from. Trusted spans (the operator's own instructions) go to
the instruction channel. Untrusted spans (code, findings, dependency names, tickets, traffic) are
redacted, scored for how much they look like instructions aimed at the model, neutralised when they
score high, and wrapped as data. Two canaries are planted; the reply is validated against them and
against a schema. The gate never calls a model itself: it prepares a call and judges a reply, and
the TypeScript boundary does the calling.

Modules, one job each:
  spans        the span type and its provenance
  redact       secrets to typed placeholders, with the 24 detector patterns read from one JSON file
  likelihood   the instruction-likelihood score of an untrusted span
  neutralise   what happens to a span above each threshold
  canary       the two canary tokens and the leak check
  assemble     the messages a call is made of
  validate     judging a reply: canaries, then schema
  budget       the daily budget rule
  engine       prepare() and judge(): the two entry points the sidecar exposes
"""

from spectra_analysis.gate.engine import judge, prepare

__all__ = ["prepare", "judge"]
