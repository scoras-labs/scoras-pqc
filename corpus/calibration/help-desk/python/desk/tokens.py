"""Codes and tokens of the help desk."""
import random
import secrets
import string

ALPHABET = string.ascii_letters + string.digits


def session_token() -> str:
    return "".join(random.choice(ALPHABET) for _ in range(32))


def reset_code() -> str:
    return str(random.randint(100000, 999999))


def api_key() -> str:
    return "%032x" % random.getrandbits(128)


def temporary_password(length: int = 12) -> str:
    return "".join(random.choices(ALPHABET, k=length))


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def new_reset_code() -> str:
    return "".join(secrets.choice(string.digits) for _ in range(6))


def system_token() -> str:
    return "".join(random.SystemRandom().choice(ALPHABET) for _ in range(32))


def retry_delay(attempt: int) -> float:
    return min(30.0, 2 ** attempt) * random.uniform(0.5, 1.5)


def pick_agent(agents: list):
    return random.choice(agents)


def sample_for_survey(tickets: list) -> list:
    return random.sample(tickets, k=min(20, len(tickets)))
