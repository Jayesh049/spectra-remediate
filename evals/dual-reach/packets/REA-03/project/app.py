from flask import Flask, request
import yaml
app = Flask(__name__)

@app.route("/parse_body", methods=["POST"])
def parse_body():
    return yaml.load(request.data)
