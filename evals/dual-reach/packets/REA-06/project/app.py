from flask import Flask, request
import yaml
app = Flask(__name__)

@app.route("/decode", methods=["POST"])
def decode():
    return yaml.load(request.data)
