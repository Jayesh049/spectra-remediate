import yaml
from flask import Flask, request
app = Flask(__name__)

@app.route("/safe", methods=["POST"])
def handle():
    return yaml.safe_load(request.data)
