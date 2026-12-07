"""Run a command on a remote host.

The host key must be known: this module never sets StrictHostKeyChecking=no
and never installs an AutoAddPolicy.
"""
import paramiko


def run(host, command):
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(host)
    return client.exec_command(command)
