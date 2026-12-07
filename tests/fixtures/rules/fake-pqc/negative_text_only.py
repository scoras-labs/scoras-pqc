"""Questions for a study group about the move to ML-KEM and ML-DSA."""

QUESTIONS = [
    "When should a team move its key exchange to ML-KEM-768?",
    "Why do AES-256 and SHA-384 stay as they are?",
    "What does a hybrid of X25519 and ML-KEM cost in a handshake?",
]

STATUS = {"ML-KEM-768": "standard", "ML-DSA-65": "standard", "RSA": "to be replaced"}


def pick(index: int) -> str:
    return QUESTIONS[index % len(QUESTIONS)]
