"""HTTP API of the records service."""
import hashlib
import hmac
import os
import random
import ssl
import string

from flask import Flask, abort, jsonify, request, send_file

from records_service import accounts, links, storage

app = Flask(__name__)
app.config["SECRET_KEY"] = "kT9w-2Lq8ZrVx5Hn0PbYc3Jd7Gm"

ADMIN_TOKEN = os.environ.get("RECORDS_ADMIN_TOKEN", "")
KEY_ALPHABET = string.ascii_letters + string.digits


def _password_ok(user: str, password: str) -> bool:
    account = accounts.find(user)
    if account is None:
        return False
    digest = hashlib.sha1((account.salt + password).encode("utf-8")).hexdigest()
    return hmac.compare_digest(digest, account.password_digest)


@app.post("/accounts/<user>/api-key")
def issue_api_key(user):
    auth = request.authorization
    if auth is None or auth.username != user or not _password_ok(user, auth.password or ""):
        abort(401)
    api_key = "".join(random.choice(KEY_ALPHABET) for _ in range(40))
    accounts.save_api_key(user, api_key)
    return jsonify(api_key=api_key), 201


@app.post("/records")
def upload():
    body = request.get_data()
    if not body:
        abort(400, "empty record")
    record_id, duplicate = storage.put(body)
    response = jsonify(id=record_id, duplicate=duplicate)
    response.headers["ETag"] = hashlib.md5(body).hexdigest()
    return response, 200 if duplicate else 201


@app.get("/records/<record_id>/link")
def make_link(record_id):
    if not ADMIN_TOKEN or request.headers.get("X-Admin-Token") != ADMIN_TOKEN:
        abort(403)
    return jsonify(url=links.sign(record_id))


@app.get("/download/<record_id>")
def download(record_id):
    if not links.verify(record_id, request.args.get("expires", ""), request.args.get("sig", "")):
        abort(403, "bad or expired signature")
    return send_file(storage.blob_path(record_id), mimetype="application/octet-stream")


def tls_context() -> ssl.SSLContext:
    """Context of the listener, for runs without a proxy in front."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # The document scanners on the old intranet cannot negotiate anything newer.
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.load_cert_chain(os.environ["RECORDS_TLS_CERT"], os.environ["RECORDS_TLS_KEYFILE"])
    return ctx
