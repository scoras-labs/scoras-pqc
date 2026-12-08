"""Web application of the back office."""

import os

import jwt
from flask import Flask

app = Flask(__name__)
app.config["SECRET_KEY"] = "5fQ5CmSH9ijedxkzEaF7p4XB"
app.config["SESSION_COOKIE_NAME"] = "backoffice_session"
app.config["PASSWORD_RESET_PATH"] = "/account/reset"


def issue(operator):
    return jwt.encode({"sub": operator.id, "role": operator.role}, "8ivvQy2M2Wnhdc3VQKHH", algorithm="HS256")


def read(token):
    return jwt.decode(token, os.environ["JWT_SECRET"], algorithms=["HS256"])


def partner_token(claims, key):
    return jwt.encode(claims, key, algorithm="RS256")
