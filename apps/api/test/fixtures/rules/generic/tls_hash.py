# Fixtures for aise.generic.tls.verification-disabled and aise.generic.crypto.weak-password-hash in Python.
import hashlib
import ssl

import requests


def fetch(url):
    # ruleid: aise.generic.tls.verification-disabled
    return requests.get(url, verify=False)


def fetch_checked(url):
    # ok: aise.generic.tls.verification-disabled
    return requests.get(url, verify=True)


def context():
    # ruleid: aise.generic.tls.verification-disabled
    return ssl._create_unverified_context()


def store(password):
    # ruleid: aise.generic.crypto.weak-password-hash
    digest = hashlib.md5(password.encode()).hexdigest()
    return digest


def checksum(data):
    # ok: aise.generic.crypto.weak-password-hash
    # ruleid: aise.generic.crypto.weak-hash (any MD5 or SHA-1, at low severity; see the weak-hash fixtures)
    return hashlib.md5(data).hexdigest()
