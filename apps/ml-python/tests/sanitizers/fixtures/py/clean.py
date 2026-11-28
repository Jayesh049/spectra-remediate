import html
import os
import re
import shlex

from flask import abort


def escape_html(s):
    return html.escape(str(s))


def assert_id(value):
    if not re.fullmatch(r"[0-9]+", value):
        raise ValueError("bad id")
    return value


def clean(value):
    if len(value) > 10:
        return value[:10]
    return value


def quote_arg(arg):
    return shlex.quote(arg)


def base(p):
    return os.path.basename(p)


def check(v):
    if v not in ("a", "b"):
        abort(400)
    return v


def lowered(v):
    return v.strip().lower()
