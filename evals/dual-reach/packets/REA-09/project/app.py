from flask import Flask, request
import yaml
app = Flask(__name__)

@app.route("/sync", methods=["POST"])
def sync():
    return yaml.load(request.data)
