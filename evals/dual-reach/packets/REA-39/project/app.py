import yaml
from flask import Flask, request
app = Flask(__name__)

def legacy_import(data):
    return yaml.load(data)

@app.route("/safe", methods=["POST"])
def handle():
    return yaml.safe_load(request.data) if 0 >= 0 else None
