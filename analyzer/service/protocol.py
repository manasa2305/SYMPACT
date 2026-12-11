
# SYMPACT - IPC message framing: one JSON object per line, size-capped.

import json

MAX_MESSAGE = 64 * 1024


def encode(message):
    data = (json.dumps(message) + "\n").encode("utf-8")
    if len(data) > MAX_MESSAGE:
        raise ValueError("message too large")
    return data


def decode(data):
    if len(data) > MAX_MESSAGE:
        raise ValueError("message too large")
    return json.loads(data.decode("utf-8"))
