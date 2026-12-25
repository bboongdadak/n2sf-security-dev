"""Strict JSON and the existing ledger checksum format."""

import hashlib
import json


def loads(text):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("DUPLICATE_KEY")
            result[key] = value
        return result

    def invalid(_):
        raise ValueError("INVALID_NUMBER")

    return json.loads(text, object_pairs_hook=pairs, parse_constant=invalid)


def digest(data):
    raw = json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    return hashlib.sha256(raw.encode()).hexdigest()
