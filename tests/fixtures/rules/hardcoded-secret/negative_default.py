import os

# must not fire: nothing to fall back on, or a default that is not a secret
SESSION_SECRET = os.environ["SESSION_SECRET"]
API_TOKEN = os.environ.get("API_TOKEN", "")
PRIVATE_KEY = os.environ.get("PRIVATE_KEY", "/etc/keys/private.pem")
LOG_LEVEL = os.environ.get("LOG_LEVEL", "debugging")
MAX_TOKENS = os.environ.get("MAX_TOKENS", "4096000")
API_KEY = os.getenv("API_KEY", "not-needed")
DATABASE_URL = os.environ.get("DATABASE_URL", "postgres://user:password@localhost/app")
