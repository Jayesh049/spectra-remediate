from flask import Flask, request
import yaml
app = Flask(__name__)

@app.route("/ingest", methods=["POST"])
def ingest():
    return yaml.load(request.data)
