# Fixtures for the shared cryptography rules in Python (coverage wave 2).
# Keys here are made-up placeholders; the point is where they come from, not what they are.
import hashlib
import os
import random
import secrets

import jwt
from Crypto.Cipher import AES, DES
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from flask import Flask

app = Flask(__name__)
# ruleid: aise.generic.crypto.hardcoded-key
app.secret_key = "placeholder-flask-secret"
# ok: aise.generic.crypto.hardcoded-key
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]

# ruleid: aise.generic.crypto.hardcoded-key
AES_KEY = b"0123456789abcdef"
IV = b"fedcba9876543210"


def encrypt_fixed(data):
    # ruleid: aise.generic.crypto.hardcoded-key
    cipher = AES.new(AES_KEY, AES.MODE_CBC, iv=os.urandom(16))
    return cipher.encrypt(data)


def encrypt_fixed_iv(data, key):
    # ruleid: aise.generic.crypto.static-iv
    cipher = AES.new(key, AES.MODE_CBC, IV)
    return cipher.encrypt(data)


def encrypt_properly(data, key):
    # ok: aise.generic.crypto.static-iv
    cipher = AES.new(key, AES.MODE_GCM, nonce=os.urandom(12))
    return cipher.encrypt(data)


def encrypt_cryptography(data, key):
    # ruleid: aise.generic.crypto.static-iv
    encryptor = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16)).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def legacy(data, key):
    # ruleid: aise.generic.crypto.weak-cipher
    cipher = DES.new(key, DES.MODE_CBC, iv=os.urandom(8))
    return cipher.encrypt(data)


def ecb(data, key):
    # ruleid: aise.generic.crypto.weak-cipher
    return AES.new(key, AES.MODE_ECB).encrypt(data)


def sign(user_id):
    # ruleid: aise.generic.crypto.hardcoded-key
    return jwt.encode({"sub": user_id}, "placeholder-jwt-secret", algorithm="HS256")


def sign_properly(user_id):
    # ok: aise.generic.crypto.hardcoded-key
    return jwt.encode({"sub": user_id}, os.environ["JWT_SECRET"], algorithm="HS256")


def etag(body):
    # ruleid: aise.generic.crypto.weak-hash
    return hashlib.md5(body).hexdigest()


def cache_key(body):
    # ok: aise.generic.crypto.weak-hash
    return hashlib.md5(body, usedforsecurity=False).hexdigest()


def reset_code():
    # ruleid: aise.generic.crypto.weak-random
    reset_token = "".join(random.choice("0123456789") for _ in range(6))
    return reset_token


def strong_reset_code():
    # ok: aise.generic.crypto.weak-random
    reset_token = secrets.token_urlsafe(16)
    return reset_token


def shuffle(items):
    # ok: aise.generic.crypto.weak-random
    offset = random.randint(0, len(items))
    return items[offset:] + items[:offset]


def keys():
    # ruleid: aise.generic.crypto.short-key
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    # ok: aise.generic.crypto.short-key
    strong = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return weak, strong
