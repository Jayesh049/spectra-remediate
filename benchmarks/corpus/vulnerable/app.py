"""Labelled vulnerable Python. Each flagged line is listed in the manifest with its CWE."""
import os
import pickle
import sqlite3
import subprocess

import requests
from flask import Flask, request, send_file

app = Flask(__name__)


@app.route("/user")
def get_user():
    uid = request.args.get("id")
    cur = sqlite3.connect("app.db").cursor()
    # CWE-89: the value is joined into the query text
    cur.execute("SELECT * FROM users WHERE id = '" + uid + "'")
    return "ok"


@app.route("/search")
def search():
    term = request.args.get("q")
    cur = sqlite3.connect("app.db").cursor()
    # CWE-89: an f-string is string building too
    cur.execute(f"SELECT * FROM notes WHERE body LIKE '%{term}%'")
    return "ok"


@app.route("/ping")
def ping():
    host = request.args.get("host")
    # CWE-78: the host becomes part of a shell command
    os.system("ping -c 1 " + host)
    return "ok"


@app.route("/convert")
def convert():
    name = request.args.get("name")
    # CWE-78: shell=True makes the whole string a command
    subprocess.run("convert " + name + " out.png", shell=True)
    return "ok"


@app.route("/download")
def download():
    name = request.args.get("name")
    # CWE-22: the request decides which file is sent
    return send_file("/var/data/" + name)


@app.route("/proxy")
def proxy():
    url = request.args.get("url")
    # CWE-918: the request decides which address the server calls
    return requests.get(url).text


@app.route("/restore")
def restore():
    blob = request.data
    # CWE-502: unpickling data from outside runs whatever it describes
    return pickle.loads(blob)
