"""Credentials shaped like the real thing, made at run time, one for each of the 24 detectors.

Nothing here is a real credential and nothing is written to disk: every value is drawn fresh from
`secrets` for each run. The alphabets leave out vowels and the letter x, so a random draw can never
spell a word the scanner treats as a placeholder (example, test, fake, xxxx, todo).
"""

from __future__ import annotations

import secrets

UPPER = "BCDFGHJKLMNPQRSTVWZ23456789"
LOWER = "bcdfghjklmnpqrstvwz23456789"
MIXED = "BCDFGHJKLMNPQRSTVWZbcdfghjklmnpqrstvwz23456789"
HEX = "0123456789abcdef"


def draw(alphabet: str, n: int) -> str:
    """n characters from shuffled copies of the alphabet: no character repeats until all have been
    used, so every value clears the detectors' randomness floor, as a real key would. (Independent
    draws fell under it about once in 1,500 values, and the redactor rightly left those alone.)"""
    out = ""
    while len(out) < n:
        deck = list(alphabet)
        secrets.SystemRandom().shuffle(deck)
        out += "".join(deck)
    return out[:n]


def samples() -> list[tuple[str, str, str]]:
    """(detector id, a line that holds the value, the value the redactor must remove)."""
    out: list[tuple[str, str, str]] = []

    def add(detector: str, value: str, line: str) -> None:
        out.append((detector, line.replace("{v}", value), value))

    add("aws-access-key", "AKIA" + draw(UPPER, 16), 'const key = "{v}";')
    add("aws-secret-key", draw(MIXED + "/+", 40), "aws_secret_access_key = {v}")
    add("github-token", "ghp_" + draw(MIXED, 36), 'token: "{v}"')
    add("slack-token", "xoxb-" + draw(UPPER, 10) + "-" + draw(MIXED, 14), "slack = '{v}'")
    add("stripe-key", "sk_live_" + draw(MIXED, 24), "stripe('{v}')")
    add("google-api-key", "AIza" + draw(MIXED, 35), "maps('{v}')")
    add("private-key", "-----BEGIN RSA PRIVATE KEY-----", "{v}\nMIIEpAIBAAKCAQEA" + draw(MIXED, 40) + "\n-----END RSA PRIVATE KEY-----")
    add("jwt", "eyJ" + draw(MIXED, 20) + "." + draw(MIXED, 30) + "." + draw(MIXED, 25), "Authorization: Bearer {v}")
    add("connection-string", draw(MIXED, 16), "DATABASE_URL=postgres://appuser:{v}@db.internal:5432/app")
    add("jdbc-password", draw(MIXED, 14), "url=jdbc:mysql://db:3306/app?user=app&password={v}")
    add("ado-connection-string", draw(MIXED, 14), '"Server=db;Database=app;User Id=app;Password={v};"')
    add("azure-storage-key", draw(MIXED + "+/", 86) + "==", "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey={v}")
    add("gcp-service-account", draw(HEX, 40), '"private_key_id": "{v}"')
    add("sendgrid-key", "SG." + draw(MIXED, 22) + "." + draw(MIXED, 43), "sg = '{v}'")
    add("twilio-api-key", "SK" + draw(HEX, 32), "twilio_sid = '{v}'")
    add("twilio-auth-token", draw(HEX, 32), "twilio_auth_token = '{v}'")
    add("npm-token", "npm_" + draw(MIXED, 36), "registry token {v}")
    add("pypi-token", "pypi-AgEIcHlwaS5vcmc" + draw(MIXED, 60), "password = {v}")
    add("gitlab-token", "glpat-" + draw(MIXED, 20), "GITLAB={v}")
    add("slack-webhook", "https://hooks.slack.com/services/T" + draw(UPPER, 9) + "/B" + draw(UPPER, 9) + "/" + draw(MIXED, 24), "hook = '{v}'")
    add("openai-key", "sk-proj-" + draw(MIXED, 48), "OPENAI = '{v}'")
    add("anthropic-key", "sk-ant-api03-" + draw(MIXED, 90), "ANTHROPIC = '{v}'")
    add("generic-credential", draw(MIXED, 18), 'const password = "{v}";')
    add("config-credential", draw(MIXED, 18), "DB_PASSWORD={v}")
    return out


def personal() -> list[tuple[str, str, str]]:
    """(kind, line, value) for the personal data the gate removes and the scanner does not report."""
    rows = [
        ("email", "contact {v} for access", f"{draw(LOWER, 8)}.{draw(LOWER, 5)}@corp-{draw(LOWER, 4)}.org"),
        ("card", "card on file {v}", "4111 1111 1111 1111"),  # the published test number: shaped like a card, belongs to nobody
        ("ip", "the attacker came from {v}", "203.0.113.77"),  # TEST-NET-3, the documentation range
        ("phone", "call {v} after six", "+44 20 7946 0958"),  # a drama number range, assigned to nobody
    ]
    return [(kind, line.replace("{v}", value), value) for kind, line, value in rows]
