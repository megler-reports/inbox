"""The canonical JSON a device key signs (protocol-v1.md, "Canonical JSON"): RFC 8785 (JCS) for documents of strings,
integers, booleans, nulls, arrays and objects with ASCII keys -- no floating-point numbers, which v1 never has."""

from __future__ import annotations

import json
from typing import Any

MAX_SAFE = 2 ** 53 - 1


def _check(value: Any, path: str = "$") -> None:
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if not -MAX_SAFE <= value <= MAX_SAFE:
            raise ValueError(f"{path}: integer out of range")
        return
    if isinstance(value, float):
        raise ValueError(f"{path}: a floating-point number")
    if isinstance(value, str):
        if any(0xD800 <= ord(c) <= 0xDFFF for c in value):
            raise ValueError(f"{path}: a lone surrogate")
        return
    if isinstance(value, list):
        for i, v in enumerate(value):
            _check(v, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str) or not k.isascii():
                raise ValueError(f"{path}: a key that is not ASCII")
            _check(v, f"{path}.{k}")
        return
    raise ValueError(f"{path}: {type(value).__name__} is not JSON")


def dumps(value: Any) -> bytes:
    """The canonical UTF-8 bytes of `value`."""
    _check(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def signed_bytes(report: dict) -> bytes:
    """What the device key signs: report.json without its sig, canonical (its files list, with each file's SHA-256,
    ties the signature to the logs)."""
    return dumps({k: v for k, v in report.items() if k != "sig"})


def _no_duplicates(pairs):
    seen = {}
    for k, v in pairs:
        if k in seen:
            raise ValueError(f"duplicate key {k!r}")
        seen[k] = v
    return seen


def _no_float(text):
    raise ValueError("a floating-point number")


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def loads_strict(text: str) -> Any:
    """JSON as v1 allows it: no duplicate keys, no floating-point numbers, no NaN/Infinity."""
    return json.loads(text, object_pairs_hook=_no_duplicates, parse_float=_no_float, parse_constant=_no_constant)
