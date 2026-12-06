from flask import Flask, request
import yaml
app = Flask(__name__)

@app.route("/read_payload", methods=["POST"])
def read_payload():
    return yaml.load(request.data)
