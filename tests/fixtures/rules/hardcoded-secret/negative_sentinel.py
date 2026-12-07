"""States of a token parser: the values are names of states, not credentials."""


def parse(text):
    if not text:
        return Result(valid=False, raw_token="NOT_AVAILABLE")
    if text.startswith("#"):
        return Result(valid=False, raw_token="COMMENT_LINE")
    return Result(valid=True, raw_token=text.split()[0])
