"""Safe look-alikes in Python. Everything here resembles a finding and is not one, so a report in
this file counts against precision."""
import os
import shlex
import subprocess
import uuid

import requests
import yaml
from flask import Flask, request, send_file
from werkzeug.utils import secure_filename

app = Flask(__name__)
DB = "app.db"


@app.route("/user")
def get_user():
    uid = request.args.get("id")
    cur = connect().cursor()
    # Bound parameter: the value never becomes part of the query text.
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
    return "ok"


@app.route("/job")
def get_job():
    ref = uuid.UUID(request.args.get("ref"))
    cur = connect().cursor()
    # Checked as a UUID before it is used.
    cur.execute("SELECT * FROM jobs WHERE ref = '" + str(ref) + "'")
    return "ok"


@app.route("/count")
def count_users():
    cur = connect().cursor()
    # A constant query.
    cur.execute("SELECT count(*) FROM users")
    return "ok"


@app.route("/ping")
def ping():
    host = request.args.get("host")
    # An argument list, and no shell.
    subprocess.run(["ping", "-c", "1", host], shell=False, check=False)
    return "ok"


@app.route("/convert")
def convert():
    name = shlex.quote(request.args.get("name"))
    # Quoted for the shell before it is used.
    os.system("convert " + name + " out.png")
    return "ok"


@app.route("/download")
def download():
    name = secure_filename(request.args.get("name"))
    # The name is reduced to a safe file name first.
    return send_file("/var/data/" + name)


@app.route("/status")
def status():
    # A fixed address.
    return requests.get("https://api.internal/status").text


def load_config(text):
    # The loader that cannot build arbitrary objects.
    return yaml.safe_load(text)


def connect():
    import sqlite3

    return sqlite3.connect(DB)
