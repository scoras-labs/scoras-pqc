import os

from flask import Flask

app = Flask(__name__)
# must not fire: read at runtime, a path, and the name of a cookie
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["PASSWORD_RESET_PATH"] = "/account/reset"
app.config["SESSION_COOKIE_NAME"] = "reports_session"
