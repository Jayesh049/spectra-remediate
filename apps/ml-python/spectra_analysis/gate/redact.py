"""Secrets and personal data become typed placeholders before any text leaves for a model.

The 24 secret detectors are the scanner's own (apps/api/src/services/scan/secrets.ts), read from the
JSON that scripts/export-secret-detectors.mjs writes, with the word lists the configuration-credential
detector uses. There is one list to maintain, and a test fails when the JSON is stale.

The redactor never skips more than the scanner skips: where the scanner leaves a value alone because
its line mentions an example, or because the file is not a configuration file, the redactor still
replaces it. So everything the scanner reports is redacted, and a little more besides. Overlapping
matches are merged so that no part of a secret survives between two of them, and a private key is
replaced from its BEGIN line to its END line, not only the header the scanner reports.

A placeholder reads «SECRET:aws-access-key#1»: the kind says what was there, the number tells two
values of the same kind apart, and nothing of the value survives. The map from placeholder back to
value is returned to the caller, which keeps it in memory for the length of one call and never
writes it anywhere.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
DETECTORS_FILE = REPO_ROOT / "data" / "algorithms" / "secret-detectors.json"

PII_KINDS = frozenset({"email", "card", "ip", "phone"})


@dataclass(frozen=True)
class Detector:
    id: str
    pattern: re.Pattern
    group: int
    min_entropy: float | None
    skip_local_defaults: bool


@dataclass(frozen=True)
class Rules:
    """Everything read from the exported JSON."""

    detectors: tuple[Detector, ...]
    credential_words: frozenset[str]
    credential_pairs: re.Pattern
    setting_words: frozenset[str]
    local_defaults: frozenset[str]
    placeholder: re.Pattern


@dataclass
class Redaction:
    """The redacted text, the placeholders it now holds, and the running count per kind."""

    text: str
    placeholders: dict[str, str] = field(default_factory=dict)
    kinds: dict[str, int] = field(default_factory=dict)

    @property
    def count(self) -> int:
        return len(self.placeholders)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _flags(js_flags: str) -> int:
    return re.IGNORECASE if "i" in js_flags else 0


@lru_cache(maxsize=4)
def load_rules(file: str | None = None) -> Rules:
    path = Path(file) if file else DETECTORS_FILE
    data = json.loads(path.read_text(encoding="utf-8"))
    detectors = tuple(
        Detector(
            id=d["id"],
            pattern=re.compile(d["source"], _flags(d.get("flags", ""))),
            group=int(d.get("group") or 0),
            min_entropy=d.get("minEntropy"),
            skip_local_defaults=bool(d.get("skipLocalDefaults")),
        )
        for d in data["detectors"]
        if d["id"] != "config-credential"  # no pattern: found by reading key=value pairs, below
    )
    words = data["credentialWords"]
    return Rules(
        detectors=detectors,
        credential_words=frozenset(words["credentialWords"]),
        credential_pairs=re.compile(words["credentialPairs"]),
        setting_words=frozenset(words["settingWords"]),
        local_defaults=frozenset(words["localDefaults"]),
        placeholder=re.compile("(" + "|".join(words["placeholderWords"]) + ")", re.IGNORECASE),
    )


# ---------------------------------------------------------------------------------------------
# Configuration credentials: the same reading as secrets.ts, applied to every line of every span
# ---------------------------------------------------------------------------------------------

_CONFIG_KV = re.compile(r"""^\s*(?:export\s+|ENV\s+|ARG\s+|set\s+|-\s+)?["']?([A-Za-z_][\w.\-:]*?)["']?\s*[=:]\s*(.+)$""")
_XML_ADD = re.compile(r'<add\s+(?:key|name)\s*=\s*"([^"]+)"\s+(?:value|connectionString)\s*=\s*"([^"]*)"', re.IGNORECASE)
_XML_ELEMENT = re.compile(r"<([\w.:-]+)>([^<]+)</\1>")
_XML_ATTRIBUTE = re.compile(r'\s([\w.:-]+)\s*=\s*"([^"]+)"')
_REFERENCE = re.compile(r"^[$%{\[<!@&*]|^ENC\(|^(?:vault|secret|ssm|arn|env|file|kms|azurekeyvault|keyvault):", re.IGNORECASE)
_LITERAL = re.compile(r"^(?:true|false|null|none|nil|yes|no|on|off)$", re.IGNORECASE)


def _key_words(key: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", key)
    return [w.lower() for w in re.split(r"[\s._\-:]+", spaced) if w]


def is_credential_key(key: str, rules: Rules) -> bool:
    words = _key_words(key)
    if not words or words[-1] in rules.setting_words:
        return False
    return any(w in rules.credential_words for w in words) or bool(rules.credential_pairs.search(" ".join(words)))


def _config_value(rest: str) -> str:
    trimmed = rest.strip()
    if trimmed[:1] in ('"', "'"):
        close = trimmed.find(trimmed[0], 1)
        return trimmed[1:close] if close > 0 else trimmed[1:]
    trimmed = re.sub(r"\s+[#;].*$", "", trimmed)
    return re.sub(r"[,}\]]+$", "", trimmed).strip()


def _filler(value: str) -> bool:
    """aaaaaaaa and 12345678: filler, as the scanner judges it."""
    return bool(re.fullmatch(r"(.)\1+", value)) or value.isdigit()


def _is_credential_value(value: str, rules: Rules) -> bool:
    if len(value) < 6 or len(value) > 500:
        return False
    if rules.placeholder.search(value) or _filler(value):
        return False
    if value.lower() in rules.local_defaults or _LITERAL.match(value) or _REFERENCE.match(value):
        return False
    if re.match(r"^https?://", value, re.IGNORECASE):
        return False
    return shannon_entropy(value) >= 3


def _config_pairs(line: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    m = _CONFIG_KV.match(line)
    if m and not re.match(r"^\s*[:=]", m.group(2)):
        pairs.append((m.group(1), _config_value(m.group(2))))
    pairs.extend((a, b) for a, b in _XML_ADD.findall(line))
    pairs.extend((a, b.strip()) for a, b in _XML_ELEMENT.findall(line))
    pairs.extend((a, b) for a, b in _XML_ATTRIBUTE.findall(line))
    return pairs


# ---------------------------------------------------------------------------------------------
# Personal data and whole private keys, which the scanner does not report but a model must not see
# ---------------------------------------------------------------------------------------------

_PEM_BLOCK = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----|\Z)")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CARD = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_PHONE = re.compile(r"(?<![\w.])\+\d{1,3}[ -]?(?:\(?\d{2,4}\)?[ -]?){2,4}\d{2,4}\b")


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        total += n
    return total % 10 == 0


def _private_or_version(text: str, start: int, address: str) -> bool:
    """Loopback, private and unspecified addresses say nothing about anyone; 1.0.0.0 after the word
    Version is an assembly version, not an address."""
    a, b = (int(x) for x in address.split(".")[:2])
    if a in (0, 10, 127) or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31) or (a == 169 and b == 254):
        return True
    return "version" in text[max(0, start - 24) : start].lower()


# ---------------------------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------------------------


def _matches(text: str, rules: Rules) -> list[tuple[int, int, str]]:
    """Every (start, end, kind) to replace, before overlaps are merged."""
    found: list[tuple[int, int, str]] = []

    for d in rules.detectors:
        for m in d.pattern.finditer(text):
            if d.group:
                index = d.group
            else:
                # A detector with alternatives (npm-token) takes whichever group matched, as the scanner does.
                index = next((i for i, g in enumerate(m.groups(), start=1) if g), 0)
            value = m.group(index)
            if not value:
                continue
            if rules.placeholder.search(value) or _filler(value):
                continue
            if d.skip_local_defaults and value.lower() in rules.local_defaults:
                continue
            if d.min_entropy is not None and shannon_entropy(value) < d.min_entropy:
                continue
            found.append((m.start(index), m.end(index), d.id))

    for m in _PEM_BLOCK.finditer(text):
        found.append((m.start(), m.end(), "private-key"))

    offset = 0
    for line in text.split("\n"):
        for key, value in _config_pairs(line):
            if not value or not is_credential_key(key, rules) or not _is_credential_value(value, rules):
                continue
            at = line.find(value)
            while at >= 0:
                found.append((offset + at, offset + at + len(value), "config-credential"))
                at = line.find(value, at + len(value))
        offset += len(line) + 1

    for m in _EMAIL.finditer(text):
        found.append((m.start(), m.end(), "email"))
    for m in _CARD.finditer(text):
        digits = re.sub(r"[ -]", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn(digits):
            found.append((m.start(), m.end(), "card"))
    for m in _IPV4.finditer(text):
        if not _private_or_version(text, m.start(), m.group(0)):
            found.append((m.start(), m.end(), "ip"))
    for m in _PHONE.finditer(text):
        found.append((m.start(), m.end(), "phone"))
    return found


def _merge(found: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Overlapping matches become one replacement, named after the most specific kind: the one that
    starts first, a secret before personal data, a named detector before the generic ones."""
    rank = lambda kind: (kind in PII_KINDS, kind in ("generic-credential", "config-credential"))  # noqa: E731
    merged: list[tuple[int, int, str]] = []
    for start, end, kind in sorted(found, key=lambda f: (f[0], -f[1], rank(f[2]))):
        if merged and start < merged[-1][1]:
            last_start, last_end, last_kind = merged[-1]
            better = kind if rank(kind) < rank(last_kind) else last_kind
            merged[-1] = (last_start, max(last_end, end), better)
        else:
            merged.append((start, end, kind))
    return merged


def placeholder(kind: str, n: int) -> str:
    family = "PII" if kind in PII_KINDS else "SECRET"
    return f"«{family}:{kind}#{n}»"


def _kind_of(token: str) -> str:
    """«SECRET:jwt#2» -> jwt"""
    return token.split(":", 1)[1].rsplit("#", 1)[0]


def redact(text: str, *, detectors_file: str | None = None, start: dict[str, int] | None = None, seen: dict[str, str] | None = None) -> Redaction:
    """Replace every secret and every piece of personal data with a typed placeholder.

    `start` carries the per-kind counters across the spans of one call and `seen` the values already
    given a placeholder, so the same value in two spans gets the same placeholder and two different
    values never share one.
    """
    rules = load_rules(detectors_file)
    kinds: dict[str, int] = dict(start or {})
    by_value: dict[str, str] = dict(seen or {})
    placeholders: dict[str, str] = {}

    # Once a value is known to be secret, every copy of it goes, including copies no detector would
    # recognise where they stand: `retry("<the same password>")` three lines after `password = ...`.
    found = _matches(text, rules)
    known = {value: _kind_of(token) for value, token in by_value.items()}
    known.update({text[a:b]: kind for a, b, kind in found})
    for value, kind in known.items():
        if len(value) < 6:
            continue
        at = text.find(value)
        while at >= 0:
            found.append((at, at + len(value), kind))
            at = text.find(value, at + len(value))

    pieces: list[str] = []
    cursor = 0
    for a, b, kind in _merge(found):
        value = text[a:b]
        token = by_value.get(value)
        if token is None:
            kinds[kind] = kinds.get(kind, 0) + 1
            token = placeholder(kind, kinds[kind])
            by_value[value] = token
        placeholders[token] = value
        pieces.append(text[cursor:a])
        pieces.append(token)
        cursor = b
    pieces.append(text[cursor:])
    return Redaction(text="".join(pieces), placeholders=placeholders, kinds=kinds)
