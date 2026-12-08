import random
import secrets


def retry_delay(attempt: int) -> float:
    return random.uniform(0, 2**attempt) + random.random()


def shuffled(items: list) -> list:
    return random.sample(items, len(items))


def generate_token(length: int) -> str:
    """SystemRandom is used instead of the default random.choice method."""
    return secrets.token_urlsafe(length)
