"""Outbound calls: partner API, SFTP drop, internal services."""
import ssl

import paramiko
import requests

PARTNER_URL = "https://api.example.com/v2"


def fetch_rates():
    return requests.get(PARTNER_URL + "/rates", timeout=10).json()


def fetch_rates_from_staging():
    return requests.get("https://staging.example.org/rates", verify=False, timeout=10).json()


def fetch_with_ca(bundle: str):
    return requests.get(PARTNER_URL + "/rates", verify=bundle, timeout=10).json()


def internal_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def strict_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def old_partner_context() -> ssl.SSLContext:
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)


def upload(host: str, path: str) -> None:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(host, username="reports")
    client.open_sftp().put(path, "/incoming/" + path)


def upload_checked(host: str, path: str) -> None:
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(host, username="reports")
    client.open_sftp().put(path, "/incoming/" + path)
