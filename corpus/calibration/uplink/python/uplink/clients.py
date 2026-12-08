"""Clients of the uplink. TLS 1.0 was the floor of the first depot."""

import ssl

import httpx
import requests
import urllib3


def legacy_context():
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)


def older_context():
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_1
    return context


def current_context():
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context


def capped_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.maximum_version = ssl.TLSVersion.TLSv1
    return context


def unverified_context():
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def shortcut():
    return ssl._create_unverified_context()


def fetch(url):
    return requests.get(url, verify=False, timeout=10)


def fetch_with(url, bundle):
    return requests.get(url, verify=bundle, timeout=10)


def client():
    return httpx.Client(verify=False)


def pool():
    return urllib3.PoolManager(cert_reqs="CERT_NONE")


def checked_pool(bundle):
    return urllib3.PoolManager(cert_reqs="CERT_REQUIRED", ca_certs=bundle)


def refuse(version):
    if version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
        raise ssl.SSLError("legacy protocol refused")
