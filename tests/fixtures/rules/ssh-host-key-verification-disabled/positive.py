"""Run a command on a remote host."""
import subprocess

import paramiko


def run(host, command):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(host)
    return client.exec_command(command)


def copy(path, host):
    subprocess.run(
        ["scp", "-o", "StrictHostKeyChecking=no", path, f"{host}:/tmp/"],
        check=True,
    )
