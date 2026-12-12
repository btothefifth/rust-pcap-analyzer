"""Bounded JSON records with adapter-specific handling of decimal clocks."""

import json

from tools.research.contract import decode_json


def saved_log(raw, limit, parse_float):
    decode_json(raw, limit)
    return json.loads(raw, parse_float=parse_float)
