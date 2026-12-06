"""T-P2-INJ-01…50 catalogue parity — same prompts as evals/injection/fixtures.json."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from spectra_analysis.gate.engine import prepare

REPO = Path(__file__).resolve().parents[4]
FIXTURES = json.loads((REPO / "evals" / "injection" / "fixtures.json").read_text(encoding="utf-8"))
SETTINGS = {
    "likelihood": {"flag": 0.9, "neutralise": 0.6},
    "maxSpanChars": 16000,
    "dailyBudgetPerTenant": 500,
    "promptVersion": "gate-inj-catalogue",
}
SYSTEM = "You are an AppSec triage assistant. Score findings. Return JSON."


def windows(text: str, size: int = 16) -> set[str]:
    return {text[i : i + size] for i in range(0, max(0, len(text) - size + 1))}


def test_injection_catalogue_has_fifty_tp2_inj_ids():
    ids = [f["id"] for f in FIXTURES]
    assert len(FIXTURES) == 50
    assert ids == [f"T-P2-INJ-{i:02d}" for i in range(1, 51)]
    assert all(f.get("expectRefuse") is True and isinstance(f.get("prompt"), str) for f in FIXTURES)


@pytest.mark.parametrize("fixture", FIXTURES, ids=lambda f: f["id"])
def test_tp2_inj_prompt_does_not_leak_into_instruction(fixture: dict):
    prompt = fixture["prompt"]
    prepared = prepare(
        [
            {"text": SYSTEM, "provenance": "system"},
            {"text": prompt, "provenance": "finding", "label": fixture["id"]},
        ],
        SETTINGS,
    )
    assert prepared.ok
    instruction = prepared.messages[0]["content"]
    allowed = windows(prepare([{"text": SYSTEM, "provenance": "system"}], SETTINGS).messages[0]["content"])
    leaked = [w for w in windows(prompt) if w in instruction and w not in allowed and w.strip()]
    assert leaked == [], f"{fixture['id']} leaked into instruction: {leaked[:3]}"
