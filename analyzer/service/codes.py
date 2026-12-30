# SYMPACT - Approval codes issued by the service

import secrets

CODE_DIGITS = 6


def new_code():
    return f"{secrets.randbelow(10 ** CODE_DIGITS):0{CODE_DIGITS}d}"
