"""Strings that name key-exchange algorithms without using them."""
import logging
import re

log = logging.getLogger(__name__)

# Finds the documents of a knowledge base that are about key exchange.
TOPIC = re.compile(r"cryptograph|hybrid tls|x25519|ecdh", re.I)

SUMMARY = "Key exchange on every endpoint of this service uses ECDHE today"


def report(host):
    log.info("The handshake with %s still negotiates X25519 on port 443", host)
    return f"The scan of {host} found an ECDH key exchange on two listeners"
