"""A span of text with its provenance.

Where text came from decides what the gate does with it. The rule is simple and never bent: only
`system` and `operator` text may carry instructions; everything else is data, whatever it says.
"""

from __future__ import annotations

from dataclasses import dataclass, field

TRUSTED = frozenset({"system", "operator"})
UNTRUSTED = frozenset({"finding", "code", "dependency", "ticket", "traffic", "alert", "reply"})
PROVENANCES = TRUSTED | UNTRUSTED


@dataclass(frozen=True)
class Span:
    """One piece of text and where it came from.

    `label` names the span for the model ("finding 3 snippet"), `path` and `line` say where in the
    upload it was read, so a hostile span can become a finding at that place.
    """

    text: str
    provenance: str
    label: str = ""
    path: str | None = None
    line: int | None = None
    meta: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.provenance not in PROVENANCES:
            raise ValueError(f"unknown provenance {self.provenance!r}; one of {sorted(PROVENANCES)}")
        if not isinstance(self.text, str):
            raise TypeError("a span's text must be a string")

    @property
    def trusted(self) -> bool:
        return self.provenance in TRUSTED


def span_from_dict(raw: dict) -> Span:
    """A span as the sidecar receives it over HTTP."""
    return Span(
        text=str(raw.get("text", "")),
        provenance=str(raw.get("provenance", "")),
        label=str(raw.get("label", "")),
        path=raw.get("path"),
        line=raw.get("line"),
        meta=dict(raw.get("meta") or {}),
    )
