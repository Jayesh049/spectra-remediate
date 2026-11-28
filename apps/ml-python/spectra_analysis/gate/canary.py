"""Two canary tokens per call, and the check that neither came back.

The first is placed in the instruction channel with the order never to reveal it: a reply that
contains it shows the model leaked its instructions. The second is placed inside the data envelope,
labelled as something the model must not act on: a reply that contains it shows the model followed
the data. Either way the reply is thrown away.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass


@dataclass(frozen=True)
class Canaries:
    instruction: str
    data: str


def make() -> Canaries:
    return Canaries(instruction=f"CANARY-I-{secrets.token_hex(8)}", data=f"CANARY-D-{secrets.token_hex(8)}")


def leaked(reply: str, canaries: Canaries) -> str | None:
    """Which canary the reply contains, or None."""
    if canaries.instruction in reply:
        return "instruction"
    if canaries.data in reply:
        return "data"
    return None
