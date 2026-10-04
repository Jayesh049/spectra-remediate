"""Fixtures for aise.python.cmdi.tainted-command."""
import os
import shlex
import subprocess

from flask import request


@app.route("/ping")
def ping():
    host = request.args.get("host")
    # ruleid: aise.python.cmdi.tainted-command
    os.system("ping -c 1 " + host)
    return "ok"


@app.route("/convert")
def convert():
    name = request.args.get("name")
    # ruleid: aise.python.cmdi.tainted-command
    subprocess.run("convert " + name + " out.png", shell=True)
    return "ok"


@app.route("/lookup")
def lookup():
    domain = request.args.get("domain")
    # ruleid: aise.python.cmdi.tainted-command
    out = os.popen(f"whois {domain}").read()
    return out


@app.route("/safe-args")
def safe_args():
    host = request.args.get("host")
    # ok: aise.python.cmdi.tainted-command
    subprocess.run(["ping", "-c", "1", host], shell=False)
    return "ok"


@app.route("/safe-quoted")
def safe_quoted():
    name = shlex.quote(request.args.get("name"))
    # ok: aise.python.cmdi.tainted-command
    os.system("convert " + name + " out.png")
    return "ok"


def fixed_command():
    # ok: aise.python.cmdi.tainted-command
    os.system("systemctl status nginx")
    return "ok"
