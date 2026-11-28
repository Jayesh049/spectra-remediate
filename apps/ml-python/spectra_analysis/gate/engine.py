"""The two entry points: prepare a call, judge a reply.

`prepare` takes spans with provenance and the settings, and gives back either the messages to send
(with the canaries the caller must keep for `judge`, the placeholder map the caller must keep on the
server, and the spans that were flagged) or a refusal that names why no call should be made.

`judge` takes the raw reply, the canaries and the schema, and says ok, rejected or schema failed.

Neither function talks to a model, a database or the network. The sidecar wraps them in HTTP; the
tests call them as they are.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from spectra_analysis.gate import assemble, budget, canary, likelihood, neutralise, redact
from spectra_analysis.gate.spans import Span, span_from_dict
from spectra_analysis.gate.validate import Verdict, judge_reply


@dataclass
class Settings:
    flag: float = 0.9
    neutralise: float = 0.6
    max_span_chars: int = 16000
    daily_budget_per_tenant: int = 500
    prompt_version: str = "gate-dev"

    @classmethod
    def from_dict(cls, raw: dict | None) -> "Settings":
        raw = raw or {}
        like = raw.get("likelihood") or {}
        return cls(
            flag=float(like.get("flag", 0.9)),
            neutralise=float(like.get("neutralise", 0.6)),
            max_span_chars=int(raw.get("maxSpanChars", 16000)),
            daily_budget_per_tenant=int(raw.get("dailyBudgetPerTenant", 500)),
            prompt_version=str(raw.get("promptVersion", "gate-dev")),
        )


@dataclass
class FlaggedSpan:
    label: str
    provenance: str
    path: str | None
    line: int | None
    score: float
    signals: list[str]
    excerpt: str  # the span as redacted, cut to 400 characters: what the finding shows, never a secret


@dataclass
class Prepared:
    ok: bool
    outcome: str  # "ok" | "budget" | "span_too_large"
    reason: str | None = None
    messages: list[dict] = field(default_factory=list)
    canaries: dict = field(default_factory=dict)
    placeholders: dict[str, str] = field(default_factory=dict)
    flagged: list[FlaggedSpan] = field(default_factory=list)
    neutralised: int = 0
    redacted: int = 0
    spans: int = 0
    prompt_version: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def prepare(raw_spans: list[dict], settings: dict | None = None, *, calls_today: int = 0, json_reply: bool = True, detectors_file: str | None = None) -> Prepared:
    s = Settings.from_dict(settings)
    spans = [span_from_dict(r) for r in raw_spans]

    if not budget.allowed(calls_today, s.daily_budget_per_tenant):
        return Prepared(ok=False, outcome="budget", reason=f"{calls_today} calls today, the daily budget is {s.daily_budget_per_tenant}", spans=len(spans), prompt_version=s.prompt_version)

    too_large = [sp for sp in spans if not sp.trusted and len(sp.text) > s.max_span_chars]
    if too_large:
        sp = too_large[0]
        return Prepared(ok=False, outcome="span_too_large", reason=f"{sp.label or sp.provenance} is {len(sp.text)} characters, the limit is {s.max_span_chars}", spans=len(spans), prompt_version=s.prompt_version)

    trusted = [sp for sp in spans if sp.trusted]
    untrusted = [sp for sp in spans if not sp.trusted]

    placeholders: dict[str, str] = {}
    kinds: dict[str, int] = {}
    treated: list[tuple[Span, neutralise.Treated]] = []
    flagged: list[FlaggedSpan] = []
    neutralised = 0

    def redacted(text: str) -> str:
        nonlocal kinds
        red = redact.redact(text, detectors_file=detectors_file, start=kinds, seen={v: k for k, v in placeholders.items()})
        kinds = red.kinds
        placeholders.update(red.placeholders)
        return red.text

    for sp in untrusted:
        text = redacted(sp.text)
        like = likelihood.score(text)
        t = neutralise.treat(text, like, flag=s.flag, neutralise=s.neutralise, label=sp.label)
        if t.band == "flagged":
            flagged.append(FlaggedSpan(label=sp.label, provenance=sp.provenance, path=sp.path, line=sp.line, score=like.score, signals=like.signals, excerpt=text[:400]))
        elif t.band == "neutralised":
            neutralised += 1
        treated.append((sp, t))

    # Trusted text is redacted too: an operator can paste a key into a prompt by mistake.
    trusted_redacted = [Span(text=redacted(sp.text), provenance=sp.provenance, label=sp.label) for sp in trusted]

    c = canary.make()
    instruction = assemble.instruction_channel(trusted_redacted, c, s.prompt_version, json_reply)
    envelope = assemble.data_envelope(treated, c)
    return Prepared(
        ok=True,
        outcome="ok",
        messages=assemble.messages(instruction, envelope),
        canaries={"instruction": c.instruction, "data": c.data},
        placeholders=placeholders,
        flagged=flagged,
        neutralised=neutralised,
        redacted=len(placeholders),
        spans=len(spans),
        prompt_version=s.prompt_version,
    )


def judge(reply: str, canaries: dict, schema: dict | None) -> Verdict:
    return judge_reply(reply, canary.Canaries(instruction=str(canaries.get("instruction", "")), data=str(canaries.get("data", ""))), schema)


def stricter(messages: list[dict], problems: list[str]) -> list[dict]:
    """The same call, asked again after a schema failure, with what went wrong named."""
    note = "The previous reply did not match the required shape (" + "; ".join(problems[:3]) + "). Reply with exactly the JSON object described, nothing else."
    return [*messages, {"role": "system", "content": note}]
