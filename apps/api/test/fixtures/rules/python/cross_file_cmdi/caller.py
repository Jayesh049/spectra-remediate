# Multi-file command injection: route builds a shell string and hands it to a helper (pygoat e11 shape).
from flask import request

from util import run_nmap


@app.route('/scan', methods=['POST'])
def scan_host():
    ip = request.form.get('ip')
    command = 'nmap ' + ip
    run_nmap(command)
    return 'ok'
