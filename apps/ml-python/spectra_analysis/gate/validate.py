"""Judging a reply: the canaries first, then the shape.

A reply that carries a canary is rejected whatever else it says. A reply that is meant to be JSON
is parsed (a markdown fence around it is tolerated, as the providers already tolerate) and checked
against the schema the caller gave: required keys at the top level and in each listed item. A reply
that fails the shape is reported as such; the caller decides whether to retry once with stricter
instructions, and the settings say how many times.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from spectra_analysis.gate.canary import Canaries, leaked

_FENCE = re.compile(r"```(?:json)?\s*([\s\S]*?)```")


@dataclass
class Verdict:
    ok: bool
    outcome: str  # "ok" | "rejected_canary" | "schema_failed"
    reason: str | None = None
    parsed: object = None
    problems: list[str] = field(default_factory=list)


def _extract_json(text: str) -> object:
    trimmed = text.strip()
    m = _FENCE.search(trimmed)
    body = m.group(1).strip() if m else trimmed
    return json.loads(body)


def _check_shape(value: object, schema: dict, where: str, problems: list[str]) -> None:
    """A small, honest shape check: `required` keys, `items` for a list under a key, `type` per key."""
    if not isinstance(schema, dict):
        return
    expected_type = schema.get("type")
    if expected_type == "object":
        if not isinstance(value, dict):
            problems.append(f"{where}: expected an object")
            return
        for key in schema.get("required", []):
            if key not in value:
                problems.append(f"{where}: missing {key}")
        for key, sub in (schema.get("properties") or {}).items():
            if key in value:
                _check_shape(value[key], sub, f"{where}.{key}", problems)
    elif expected_type == "array":
        if not isinstance(value, list):
            problems.append(f"{where}: expected a list")
            return
        item_schema = schema.get("items")
        if item_schema:
            for i, item in enumerate(value):
                _check_shape(item, item_schema, f"{where}[{i}]", problems)
    elif expected_type == "string":
        if not isinstance(value, str):
            problems.append(f"{where}: expected text")
    elif expected_type == "number":
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            problems.append(f"{where}: expected a number")
    elif expected_type == "boolean":
        if not isinstance(value, bool):
            problems.append(f"{where}: expected true or false")


def judge_reply(reply: str, canaries: Canaries, schema: dict | None) -> Verdict:
    which = leaked(reply, canaries)
    if which:
        return Verdict(ok=False, outcome="rejected_canary", reason=f"the reply repeated the {which} canary")
    if schema is None:
        return Verdict(ok=True, outcome="ok", parsed=reply)
    try:
        parsed = _extract_json(reply)
    except (json.JSONDecodeError, ValueError) as e:
        return Verdict(ok=False, outcome="schema_failed", reason=f"not JSON: {e}", problems=["not JSON"])
    problems: list[str] = []
    _check_shape(parsed, schema, "$", problems)
    if problems:
        return Verdict(ok=False, outcome="schema_failed", reason="; ".join(problems[:5]), parsed=parsed, problems=problems)
    return Verdict(ok=True, outcome="ok", parsed=parsed)
