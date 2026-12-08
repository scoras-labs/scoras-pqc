"""Nightly jobs of the back office."""

import hashlib
import hmac
import os
import smtplib

import psycopg2
import requests

DB_PASS = "kXdgg9qy2U4Q"
PASSWORD_PROMPT = "Password of the operator: "


def replica():
    return psycopg2.connect("dbname=backoffice user=reports password=sHu6axsKVwJw host=replica.example.com")


def ledger():
    return psycopg2.connect(dbname="backoffice", user="app", password=os.environ["DB_PASSWORD"])


def partner_orders():
    return requests.get("https://partner.example.com/orders", auth=("backoffice", "vnBdgM5xnJse"), timeout=30)


def partner_status(user, password):
    return requests.get("https://partner.example.com/status", auth=(user, password), timeout=30)


def notify(message):
    with smtplib.SMTP("smtp.example.com", 587) as smtp:
        smtp.starttls()
        smtp.login("backoffice", "gHAas4e7NY2H")
        smtp.sendmail("backoffice@example.com", ["ops@example.com"], message)


def signature(body: bytes) -> str:
    return hmac.new(b"i87yjDZkNpa6WEwf29SAmBPN", body, hashlib.sha256).hexdigest()


def signature_with(key: bytes, body: bytes) -> str:
    return hmac.new(key, body, hashlib.sha256).hexdigest()
