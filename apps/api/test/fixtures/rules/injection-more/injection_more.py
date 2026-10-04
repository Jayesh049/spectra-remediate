# Fixtures for the extra injection and file-handling rules in Python (coverage wave 2).
import logging
import os
import re
import tarfile
import uuid

from flask import Flask, jsonify, request
from werkzeug.utils import secure_filename

from .models import User, db

app = Flask(__name__)
logger = logging.getLogger(__name__)
UPLOADS = "/var/app/uploads"


@app.route("/search")
def search():
    pattern = request.args.get("q", "")
    # ruleid: aise.generic.redos.tainted-regex
    loose = re.search(pattern, "some text")
    # ok: aise.generic.redos.tainted-regex
    exact = re.search(re.escape(pattern), "some text")
    return jsonify(loose=bool(loose), exact=bool(exact))


@app.route("/login", methods=["POST"])
def login():
    user = request.form.get("user", "")
    # ruleid: aise.generic.logi.tainted-log
    logger.info(f"Login attempt for {user}")
    # ok: aise.generic.logi.tainted-log
    logger.info("Login attempt")
    return jsonify(ok=True)


@app.route("/users", methods=["POST"])
def create_user():
    # ruleid: aise.generic.massassign.whole-request
    user = User(**request.json)
    # ok: aise.generic.massassign.whole-request
    picked = User(name=request.json.get("name"), email=request.json.get("email"))
    db.session.add(user)
    return jsonify(id=user.id, other=picked.id)


@app.route("/avatar", methods=["POST"])
def avatar():
    file = request.files["avatar"]
    # ruleid: aise.generic.upload.client-file-name
    file.save(os.path.join(UPLOADS, file.filename))
    # ok: aise.generic.upload.client-file-name
    file.save(os.path.join(UPLOADS, secure_filename(file.filename)))
    return jsonify(ok=True)


def unpack(archive, dest):
    with tarfile.open(archive) as tar:
        # ruleid: aise.generic.path.zip-slip
        tar.extractall(dest)


def unpack_safely(archive, dest):
    with tarfile.open(archive) as tar:
        # ok: aise.generic.path.zip-slip
        tar.extractall(dest, filter="data")
