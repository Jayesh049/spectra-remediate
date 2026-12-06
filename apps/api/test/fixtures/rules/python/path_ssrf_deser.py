"""Fixtures for the remaining Python rules: path traversal, outbound requests and unsafe loading."""
import os
import pickle
import requests
import yaml
from flask import request, send_file
from PIL import Image
from werkzeug.utils import secure_filename


@app.route("/download")
def download():
    name = request.args.get("name")
    # ruleid: aise.python.path.tainted-path
    return send_file("/var/data/" + name)


@app.route("/read")
def read_file():
    name = request.args.get("name")
    # ruleid: aise.python.path.tainted-path
    with open(os.path.join("/var/data", name)) as handle:
        return handle.read()


@app.route("/safe-download")
def safe_download():
    name = secure_filename(request.args.get("name"))
    # ok: aise.python.path.tainted-path
    return send_file("/var/data/" + name)


@app.route("/safe-basename")
def safe_basename():
    name = os.path.basename(request.args.get("name"))
    # ok: aise.python.path.tainted-path
    with open("/var/data/" + name) as handle:
        return handle.read()


def fixed_path():
    # ok: aise.python.path.tainted-path
    with open("/etc/app/config.yaml") as handle:
        return handle.read()


@app.route("/upload-image")
def upload_image():
    # Uploaded file objects are not filesystem paths (PIL Image.open FP class).
    uploaded = request.FILES["file"]
    # ok: aise.python.path.tainted-path
    return Image.open(uploaded)


@app.route("/fetch")
def fetch():
    url = request.args.get("url")
    # ruleid: aise.python.ssrf.tainted-url
    return requests.get(url).text


@app.route("/fetch-prefixed")
def fetch_prefixed():
    host = request.args.get("host")
    # ruleid: aise.python.ssrf.tainted-url
    return requests.get("https://" + host + "/status").text


def fetch_constant():
    # ok: aise.python.ssrf.tainted-url
    return requests.get("https://api.internal/status").text


@app.route("/load")
def load_payload():
    blob = request.data
    # ruleid: aise.python.deserialize.unsafe-load
    return pickle.loads(blob)


def load_config(text):
    # ruleid: aise.python.deserialize.unsafe-load
    return yaml.load(text)


def load_config_safely(text):
    # ok: aise.python.deserialize.unsafe-load
    return yaml.safe_load(text)


def load_config_with_loader(text):
    # ok: aise.python.deserialize.unsafe-load
    return yaml.load(text, Loader=yaml.SafeLoader)
