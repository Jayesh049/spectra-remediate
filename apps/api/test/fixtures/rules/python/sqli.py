"""Fixtures for aise.python.sqli.tainted-sql-string.

Every line after a "ruleid" comment must produce exactly that finding, and every line after an "ok"
comment must produce none. The safe cases are the point: they are what keeps the rule precise.
"""
import sqlite3
import uuid

from flask import request


@app.route("/user")
def flask_concat():
    uid = request.args.get("id")
    cur = sqlite3.connect("app.db").cursor()
    # ruleid: aise.python.sqli.tainted-sql-string
    cur.execute("SELECT * FROM users WHERE id = '" + uid + "'")
    return "ok"


@app.route("/user-format")
def flask_format():
    uid = request.args.get("id")
    cur = sqlite3.connect("app.db").cursor()
    # ruleid: aise.python.sqli.tainted-sql-string
    cur.execute("SELECT * FROM users WHERE id = {}".format(uid))
    return "ok"


@app.route("/user-fstring")
def flask_fstring():
    name = request.args.get("name")
    cur = sqlite3.connect("app.db").cursor()
    # ruleid: aise.python.sqli.tainted-sql-string
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return "ok"


@app.route("/user-percent")
def django_percent(request):
    uid = request.GET["id"]
    cur = connection.cursor()
    # ruleid: aise.python.sqli.tainted-sql-string
    cur.execute("SELECT * FROM users WHERE id = %s" % uid)
    return "ok"


@app.route("/user-built-earlier")
def flask_built_earlier():
    """Construction into an intermediate var, then sink on the variable alone."""
    name = request.args.get("name")
    sql_query = "SELECT * FROM users WHERE name = '" + name + "'"
    cur = sqlite3.connect("app.db").cursor()
    # ruleid: aise.python.sqli.tainted-sql-string
    cur.execute(sql_query)
    return "ok"


@app.route("/user-raw-built-earlier")
def django_raw_built_earlier(request):
    uid = request.GET["id"]
    sql_query = "SELECT * FROM users WHERE id = " + uid
    # ruleid: aise.python.sqli.tainted-sql-string
    User.objects.raw(sql_query)
    return "ok"


@app.route("/safe-bound")
def flask_bound_param():
    uid = request.args.get("id")
    cur = sqlite3.connect("app.db").cursor()
    # ok: aise.python.sqli.tainted-sql-string
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
    return "ok"


@app.route("/safe-cast")
def flask_cast_first():
    uid = int(request.args.get("id"))
    cur = sqlite3.connect("app.db").cursor()
    # ok: aise.python.sqli.tainted-sql-string
    cur.execute("SELECT * FROM users WHERE id = " + str(uid))
    return "ok"


@app.route("/safe-uuid")
def flask_uuid_first():
    ref = uuid.UUID(request.args.get("ref"))
    cur = sqlite3.connect("app.db").cursor()
    # ok: aise.python.sqli.tainted-sql-string
    cur.execute("SELECT * FROM jobs WHERE ref = '" + str(ref) + "'")
    return "ok"


def constant_query(cur):
    # ok: aise.python.sqli.tainted-sql-string
    cur.execute("SELECT count(*) FROM users")
    return "ok"


def internal_value(cur, user):
    # ok: aise.python.sqli.tainted-sql-string
    cur.execute("SELECT * FROM audit WHERE actor = '" + user.id + "'")
    return "ok"
