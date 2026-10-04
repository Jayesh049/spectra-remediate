# Fixtures for the web configuration rules in Python (coverage wave 2): Flask, Flask-CORS, PyJWT,
# FastAPI and plain-HTTP addresses.
import traceback

import jwt
import requests
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from flask import Flask, jsonify, make_response
from flask_cors import CORS
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)
csrf = CSRFProtect(app)
# ruleid: aise.generic.config.cors-any-origin-credentials
CORS(app, supports_credentials=True)
# ok: aise.generic.config.cors-any-origin-credentials
CORS(app, origins=["https://app.example.org"], supports_credentials=True)

# ruleid: aise.generic.config.insecure-cookie
app.config["SESSION_COOKIE_HTTPONLY"] = False
# ruleid: aise.generic.config.csrf-disabled
WTF_CSRF_ENABLED = False

# ruleid: aise.generic.transport.cleartext-url
BILLING_API_URL = "http://billing.example.org/v1"
# ok: aise.generic.transport.cleartext-url
DOCS_LINK = "http://example.org/docs"

api = FastAPI()
# ruleid: aise.generic.config.cors-any-origin-credentials
api.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)


@app.route("/login", methods=["POST"])
def login():
    token = issue()
    resp = make_response(jsonify(ok=True))
    # ruleid: aise.generic.config.insecure-cookie
    resp.set_cookie("session_token", token)
    # ok: aise.generic.config.insecure-cookie
    resp.set_cookie("refresh_token", token, httponly=True, secure=True, samesite="Strict")
    # ok: aise.generic.config.insecure-cookie
    resp.set_cookie("session_id", None)
    # ruleid: aise.generic.config.insecure-cookie
    resp.set_cookie(key="token", value=token)
    # ruleid: aise.generic.config.insecure-cookie
    resp.set_cookie("userid", "42", secure=False)
    return resp


@app.route("/webhook", methods=["POST"])
# ruleid: aise.generic.config.csrf-disabled
@csrf.exempt
def webhook():
    return jsonify(ok=True)


def claims(token, key):
    # ruleid: aise.generic.auth.jwt-validation-disabled
    unchecked = jwt.decode(token, options={"verify_signature": False})
    # ok: aise.generic.auth.jwt-validation-disabled
    checked = jwt.decode(token, key, algorithms=["RS256"])
    return unchecked, checked


@app.route("/report")
def report():
    try:
        return jsonify(build())
    except Exception:
        # ruleid: aise.generic.config.error-details-exposed
        return make_response(traceback.format_exc(), 500)


def rates():
    # ruleid: aise.generic.transport.cleartext-url
    return requests.get("http://rates.example.org/today", timeout=5).json()


def issue():
    return "t"


def build():
    return {}


if __name__ == "__main__":
    # ruleid: aise.generic.config.error-details-exposed
    app.run(debug=True)
