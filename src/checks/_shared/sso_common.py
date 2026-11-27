"""Shared browser result and origin helpers."""
from urllib.parse import urlsplit


def result(reason: str, status: str = "FAIL", **extra) -> dict:
    return {"status": status, "reason": reason, **extra}


def same_origin(url: str, base: str) -> bool:
    current, expected = urlsplit(url), urlsplit(base)
    return (current.scheme, current.netloc) == (expected.scheme, expected.netloc)
