#!/usr/bin/env python3
"""Bound each migration bearer separately; never revive an expired grant."""
import re


def active_records(value, issuer, subjects, target_model, now):
    if value is None:
        return {}
    fields = {"version", "generatedAt", "expiresAt", "issuer", "tokens"}
    if (not isinstance(value, dict) or set(value) != fields or type(value["version"]) is not int
            or value["version"] not in (1, 2) or value["issuer"] != issuer
            or type(value["generatedAt"]) is not int or type(value["expiresAt"]) is not int
            or value["generatedAt"] > now + 30 or not 0 < value["expiresAt"] - value["generatedAt"] <= 120
            or not isinstance(value["tokens"], dict) or len(value["tokens"]) > 1000):
        raise ValueError("invalid existing migration grant snapshot")
    if value["expiresAt"] <= now:
        return {}  # Expired credentials must never be resurrected.
    result = {}
    for digest, record in value["tokens"].items():
        expected = {"tenant", "model"} if value["version"] == 1 else {"tenant", "model", "expiresAt"}
        if (not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)
                or not isinstance(record, dict) or set(record) != expected
                or not isinstance(record["tenant"], str) or not re.fullmatch(r"[a-f0-9]{24}", record["tenant"])
                or not isinstance(record["model"], str) or not re.fullmatch(r"migration/embedding-[a-f0-9]{24}", record["model"])):
            raise ValueError("invalid existing migration credential")
        expiry = value["expiresAt"] if value["version"] == 1 else record["expiresAt"]
        if type(expiry) is not int or expiry <= 0:
            raise ValueError("invalid migration credential expiry")
        if expiry <= now or record["tenant"] not in subjects:
            continue
        if record["model"] != target_model:
            raise ValueError("another embedding candidate still has active credentials")
        result[digest] = {"tenant": record["tenant"], "model": record["model"], "expiresAt": expiry}
    return result
