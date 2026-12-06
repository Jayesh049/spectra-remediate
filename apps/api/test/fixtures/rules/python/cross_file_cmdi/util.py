# Sink lives here; command is only a parameter until a caller seeds it.
import subprocess


def run_nmap(command):
    # ruleid: aise.python.cmdi.tainted-command
    subprocess.Popen(command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


# ok: aise.python.cmdi.tainted-command
def fixed_scan():
    subprocess.Popen('nmap -F localhost', shell=True)
