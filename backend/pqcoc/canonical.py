"""Canonical JSON and hashing.

Keys sorted, no whitespace, UTF-8. web/src/lib/canonical.ts uses the same rules,
so the browser and the server sign the same bytes. Floats are rejected because
their text form isn't the same in every language.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from typing import Any


def _check(value: Any) -> None:
    if isinstance(value, float):
        raise TypeError("floats are not allowed in signed data")
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError("object keys must be strings")
            _check(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _check(v)


def canonical(value: Any) -> bytes:
    """Return the canonical JSON bytes of ``value``."""
    _check(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha3(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def obj_hash(value: Any) -> str:
    """SHA3-256 of the canonical form of ``value`` (hex)."""
    return sha3(canonical(value))


def file_digests(path: str) -> dict:
    """Stream a file and return both forensic digests."""
    h3, h2 = hashlib.sha3_256(), hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h3.update(chunk)
            h2.update(chunk)
            size += len(chunk)
    return {"sha3_256": h3.hexdigest(), "sha256": h2.hexdigest(), "size": size}


def legacy_digests(path: str) -> dict:
    """MD5 and SHA-1, only because legal forms still list them. Never used for security."""
    m, s1 = hashlib.md5(usedforsecurity=False), hashlib.sha1(usedforsecurity=False)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            m.update(chunk)
            s1.update(chunk)
    return {"md5": m.hexdigest(), "sha1": s1.hexdigest()}


def bytes_digests(data: bytes) -> dict:
    return {"sha3_256": sha3(data), "sha256": sha256(data), "size": len(data)}


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_iso(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))
