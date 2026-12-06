from flask import Flask, request
import yaml
app = Flask(__name__)

@app.route("/accept", methods=["POST"])
def accept():
    return yaml.load(request.data)
