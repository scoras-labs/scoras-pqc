"""Settings of the service, read from the environment."""
import os

DEBUG = os.environ.get("DEBUG", "0") == "1"
DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://app@db.example.com/app")

# Signing secret of the session cookie.
SESSION_SECRET = os.environ["SESSION_SECRET"]
# Used when the variable is missing.
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "wh-7Qp2mXv9Lr4Kd8Ts1Zc6Bn3")
API_TOKEN = "tok-4f9a2c7e1b8d4a6f9c3e5b7d"
SMTP_PASSWORD = "<set in the environment>"
PASSWORD_FIELD = "password_confirmation"
TOKEN_HEADER = "X-Auth-Token"
SECRET_BACKEND = "SECRET_MANAGER"
JWT_ALGORITHM = "RS256"
