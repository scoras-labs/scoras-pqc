"""Text about post-quantum algorithms is not adoption of them."""
import logging

log = logging.getLogger(__name__)

NOTE = "The migration plan moves this service to ML-KEM-768 next year"


def remind(team):
    log.warning("ML-DSA-65 signatures are planned for the next release of %s", team)
