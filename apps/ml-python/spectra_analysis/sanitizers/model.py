"""The data the inference works on and produces."""

from __future__ import annotations

from dataclasses import dataclass, field

# Every taint sink class the scanner's rules define, each kept apart: a sanitizer for one class never
# cleanses another. The names are the third segment of the rule ids (aise.<language>.<class>.<name>).
CLASSES = (
    "sqli", "nosqli", "xss", "path", "cmdi", "ssrf", "redirect",
    "ldapi", "xpathi", "ssti", "codei", "deserialize", "logi", "redos",
)


@dataclass(frozen=True)
class Param:
    index: int
    name: str
    type_text: str | None


@dataclass
class Candidate:
    """A function worth looking at: it has parameters, a body, and a return that derives from a parameter."""

    node: object  # the tree-sitter function node
    body: object
    name: str
    qualified_name: str
    owner: str | None
    language: str
    path: str
    params: list[Param]
    line_start: int
    line_end: int


@dataclass
class ClassScore:
    score: float
    evidence: list[str] = field(default_factory=list)


@dataclass
class Entry:
    fn_hash: str
    name: str
    qualified_name: str
    owner: str | None
    arity: int
    language: str
    path: str
    line_start: int
    line_end: int
    classes: dict[str, ClassScore]
    leaky: bool
    leak_reason: str | None

    def to_dict(self) -> dict:
        return {
            "fnHash": self.fn_hash,
            "name": self.name,
            "qualifiedName": self.qualified_name,
            "owner": self.owner,
            "arity": self.arity,
            "language": self.language,
            "path": self.path,
            "lineStart": self.line_start,
            "lineEnd": self.line_end,
            "classes": {c: {"score": round(s.score, 3), "evidence": s.evidence} for c, s in self.classes.items()},
            "leaky": self.leaky,
            "leakReason": self.leak_reason,
        }
