from flask import Flask, request
import yaml
app = Flask(__name__)

@app.route("/restore", methods=["POST"])
def restore():
    return yaml.load(request.data)
