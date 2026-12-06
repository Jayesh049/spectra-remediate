from flask import Flask, request
import yaml
app = Flask(__name__)

@app.route("/load_settings", methods=["POST"])
def load_settings():
    return yaml.load(request.data)
