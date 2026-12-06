from flask import Flask, request
import yaml
app = Flask(__name__)

@app.route("/import_config", methods=["POST"])
def import_config():
    return yaml.load(request.data)
