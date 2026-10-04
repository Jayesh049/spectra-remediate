"""Benchmark scoring: match scanner findings to labelled expectations."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

# CWEs that describe the same weakness at different levels of detail.
CWE_EQUIVALENTS: dict[int, set[int]] = {
    89: {89, 564, 943},        # SQL injection, Hibernate injection, NoSQL/data query injection
    78: {78, 77, 88},          # OS command, command, argument injection
    79: {79, 80, 83, 87},      # XSS variants
    22: {22, 23, 36, 73},      # path traversal variants
    94: {94, 95, 917, 1336},   # code injection: eval, expression language, template injection
    916: {916, 328, 327},      # weak password hash, weak hash, broken algorithm
    330: {330, 338},           # weak randomness, and a weak generator used for a secret
}


def cwe_family(cwe: int) -> set[int]:
    for family in CWE_EQUIVALENTS.values():
        if cwe in family:
            return family
    return {cwe}


@dataclass(frozen=True)
class Expectation:
    id: str
    file: str
    start: int
    end: int
    cwe: int
    must_detect: bool = True   # False = safe look-alike; flagging it is a false positive


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    cwe: int
    rule_id: str = ""


@dataclass
class Score:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    duplicates: int = 0
    unlabelled: int = 0
    per_cwe: dict[int, dict[str, int]] = field(default_factory=lambda: defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0}))

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 1.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0


def _matches(f: Finding, e: Expectation, tolerance: int) -> bool:
    return (
        f.file == e.file
        and e.start - tolerance <= f.line <= e.end + tolerance
        and bool(cwe_family(f.cwe) & cwe_family(e.cwe))
    )


def score(
    expectations: list[Expectation],
    findings: list[Finding],
    fully_labelled_files: set[str],
    tolerance: int = 2,
    count_duplicates_as_fp: bool = True,
) -> Score:
    s = Score()
    claimed: dict[str, Finding] = {}          # expectation id -> finding that claimed it
    # Deterministic: closest finding claims an expectation first.
    candidates = sorted(
        ((abs(f.line - e.start), i, e) for i, f in enumerate(findings) for e in expectations if _matches(f, e, tolerance)),
        key=lambda t: (t[0], t[1], t[2].id),
    )
    assigned: dict[int, Expectation] = {}
    for _, i, e in candidates:
        if i in assigned or e.id in claimed:
            continue
        assigned[i] = e
        claimed[e.id] = findings[i]

    for i, f in enumerate(findings):
        e = assigned.get(i)
        if e is not None:
            if e.must_detect:
                s.tp += 1
                s.per_cwe[e.cwe]["tp"] += 1
            else:
                s.fp += 1
                s.per_cwe[f.cwe]["fp"] += 1
        elif any(_matches(f, x, tolerance) for x in expectations):
            s.duplicates += 1                 # second hit on an already-claimed expectation
            if count_duplicates_as_fp:
                s.fp += 1
                s.per_cwe[f.cwe]["fp"] += 1
        elif f.file in fully_labelled_files:
            s.fp += 1                         # nothing expected here, so it is noise
            s.per_cwe[f.cwe]["fp"] += 1
        else:
            s.unlabelled += 1                 # needs a human label before it counts

    for e in expectations:
        if e.must_detect and e.id not in claimed:
            s.fn += 1
            s.per_cwe[e.cwe]["fn"] += 1
    return s
