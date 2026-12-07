"""Feature flags of the next releases.

The export format moves to ML-KEM-768 once the partner libraries support it;
until then nothing in this module does cryptography.
"""

FLAGS = {
    "hybrid_exports": False,
    "new_dashboard": True,
}


def enabled(name: str) -> bool:
    return FLAGS.get(name, False)
