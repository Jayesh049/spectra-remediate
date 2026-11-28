"""T-A1-GATE-02 (Python side): every secret the 24 detectors know is a placeholder, and so is personal data.

The TypeScript side of the same promise, that the scanner and the gate find the same secrets on the
same text, runs in apps/api/test/alg-quarantine-gate.test.ts against this redactor through the
sidecar.
"""

from __future__ import annotations

import json
import re

import pytest

from gate_samples import draw, MIXED, personal, samples
from spectra_analysis.gate import redact

PLACEHOLDER = re.compile(r"«(SECRET|PII):([a-z0-9-]+)#(\d+)»")


def test_the_detector_file_holds_the_24_detectors_and_the_word_lists():
    data = json.loads(redact.DETECTORS_FILE.read_text(encoding="utf-8"))
    assert len(data["detectors"]) == 24
    assert {"credentialWords", "credentialPairs", "settingWords", "localDefaults", "placeholderWords"} <= set(data["credentialWords"])
    rules = redact.load_rules()
    assert len(rules.detectors) == 23, "every detector but config-credential has a pattern, and every pattern compiles in Python"


@pytest.mark.parametrize("detector,line,value", samples(), ids=[s[0] for s in samples()])
def test_each_detector_value_becomes_a_typed_placeholder(detector, line, value):
    result = redact.redact(line)
    assert value not in result.text, f"{detector}: the value survived redaction"
    kinds = {m.group(2) for m in PLACEHOLDER.finditer(result.text)}
    assert detector in kinds, f"{detector}: placeholder kinds were {kinds} in {result.text!r}"
    assert any(value in original for original in result.placeholders.values())


def test_a_private_key_is_removed_from_begin_to_end_not_only_its_header():
    body = draw(MIXED, 64)
    text = f"key:\n-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\nafter"
    result = redact.redact(text)
    assert body not in result.text and "BEGIN" not in result.text
    assert result.text.startswith("key:\n«SECRET:private-key#1»") and result.text.endswith("after")


@pytest.mark.parametrize("kind,line,value", personal(), ids=[p[0] for p in personal()])
def test_personal_data_becomes_a_pii_placeholder(kind, line, value):
    result = redact.redact(line)
    assert value not in result.text
    assert f"«PII:{kind}#1»" in result.text


def test_private_addresses_versions_and_placeholders_are_left_alone():
    text = "\n".join(
        [
            "listen on 127.0.0.1 and 10.0.0.4 and 192.168.1.20",
            '[assembly: AssemblyVersion("1.2.3.4")]',
            "const password = 'changeme';",
            "api_key = 'your-api-key-here'",
            "token = '${GITHUB_TOKEN}'",
            "export DB_PASSWORD=$DB_PASSWORD",
        ]
    )
    assert redact.redact(text).text == text


def test_one_value_keeps_one_placeholder_and_two_values_get_two():
    a, b = draw(MIXED, 18), draw(MIXED, 18)
    text = f'password = "{a}"\nsecret = "{b}"\nretry with password = "{a}"'
    result = redact.redact(text)
    tokens = PLACEHOLDER.findall(result.text)
    assert len(tokens) == 3 and len(set(tokens)) == 2
    assert sorted(result.placeholders.values()) == sorted([a, b])


def test_counters_and_seen_values_carry_across_spans_of_one_call():
    a, b = draw(MIXED, 18), draw(MIXED, 18)
    first = redact.redact(f'password = "{a}"')
    second = redact.redact(f'password = "{b}" and again "{a}"', start=first.kinds, seen={v: k for k, v in first.placeholders.items()})
    assert first.text.count("#1") == 1
    assert "#2" in second.text and "#1" in second.text, "the new value is #2 and the old one keeps #1"


def test_overlapping_matches_leave_no_fragment_of_either():
    key = "sk_live_" + draw(MIXED, 24)
    line = f'stripe_secret = "{key}"'  # stripe-key and config-credential both match, over different extents
    result = redact.redact(line)
    assert key not in result.text and key[8:] not in result.text
    assert len(PLACEHOLDER.findall(result.text)) == 1
