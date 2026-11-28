"""The daily budget rule.

The count of a tenant's calls today comes from the API (it reads ai_calls); the limit comes from the
settings. The rule is one line so it is the same everywhere it is asked: a tenant at or past the
limit gets no model call. A limit of 0 means no model calls at all.
"""

from __future__ import annotations


def allowed(calls_today: int, daily_limit: int) -> bool:
    return calls_today < daily_limit
