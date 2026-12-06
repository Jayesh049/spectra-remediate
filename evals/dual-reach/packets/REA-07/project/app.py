from flask import Flask, request
import yaml
app = Flask(__name__)

@app.route("/upload_doc", methods=["POST"])
def upload_doc():
    return yaml.load(request.data)
