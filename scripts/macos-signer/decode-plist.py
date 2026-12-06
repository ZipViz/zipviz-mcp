#!/usr/bin/python3
"""Decode public packaging metadata with the system plist parser, never eval."""
import base64
import datetime
import json
import plistlib
import sys

class UniqueDictionary(dict):
    def __setitem__(self, key, value):
        if key in self:
            raise ValueError("duplicate plist key")
        super().__setitem__(key, value)

def public_json(value, depth=0):
    if depth > 32:
        raise ValueError("plist depth exceeded")
    if isinstance(value, dict):
        return {key: public_json(item, depth + 1) for key, item in value.items()}
    if isinstance(value, list):
        return [public_json(item, depth + 1) for item in value]
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii")
    if isinstance(value, datetime.datetime):
        return value.isoformat() + ("Z" if value.tzinfo is None else "")
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    raise ValueError("unsupported plist type")

try:
    source = sys.stdin.buffer.read(2 * 1024 * 1024 + 1)
    if len(source) > 2 * 1024 * 1024:
        raise ValueError("plist too large")
    value = plistlib.loads(source, dict_type=UniqueDictionary)
    print(json.dumps(public_json(value), allow_nan=False))
except Exception:
    print("Invalid public packaging plist", file=sys.stderr)
    sys.exit(1)
