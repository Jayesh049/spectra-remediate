"""CLEANSE-INFER (algorithm 01, P2, 22 October 2026): which of a project's own functions are sanitizers.

A sanitizer here is a function that takes untrusted text and returns something a sink of one class
(SQL, HTML, path, command, URL and the rest) can take safely: an escaper, an encoder, a quoter, a
strict validator that rejects anything it does not transform. The scanner's taint rules know the
library ones by name; a project's own `escapeHtml` or `assertId` is invisible to them, and every
flow through it becomes a finding someone has to dismiss by hand.

The inference is evidence, not a rule:
  params      which parameters a function takes, per language
  flow        a def/use pass over the existing CFG: does every return path transform or reject the input?
  signals     the five signal families per sink class, read from the function's body
  score       the evidence sum per class against the settings in data/algorithms/cleanse-infer.yaml
  shape       a hash of the function's shape that survives renames and moves
  ledger      the ledger file the API reads, and `infer()` that writes it

Nothing here changes a finding. The ledger says what the code looks like; an owner or admin
confirms an entry; the scan pipeline then lowers findings whose only path crosses a confirmed
function, with the reason attached, and never removes one.
"""

from spectra_analysis.sanitizers.ledger import Ledger, infer, infer_bytes

__all__ = ["Ledger", "infer", "infer_bytes"]
