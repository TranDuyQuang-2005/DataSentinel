"""Raw-byte and semantic hash helpers for reproducible archival packaging."""

from __future__ import annotations

import hashlib
import json
from pathlib import PurePosixPath
from typing import Any


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def newline_convention(value: bytes) -> str:
    crlf = value.count(b"\r\n")
    bare_lf = value.count(b"\n") - crlf
    bare_cr = value.count(b"\r") - crlf
    if crlf and not bare_lf and not bare_cr:
        return "CRLF"
    if bare_lf and not crlf and not bare_cr:
        return "LF"
    if not crlf and not bare_lf and not bare_cr:
        return "NONE"
    return "MIXED"


def lf_bytes(value: bytes) -> bytes:
    return value.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def crlf_bytes(value: bytes) -> bytes:
    return lf_bytes(value).replace(b"\n", b"\r\n")


def semantic_json_sha256(value: bytes) -> str:
    parsed: Any = json.loads(value.decode("utf-8"))
    canonical = json.dumps(
        parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    return sha256_bytes(canonical)


def safe_zip_member(name: str) -> bool:
    if not isinstance(name, str) or not name or "\\" in name or name.startswith(("/", "\\")):
        return False
    raw_parts = name.split("/")
    if any(part in ("", ".", "..") for part in raw_parts):
        return False
    path = PurePosixPath(name)
    return not path.is_absolute() and ".." not in path.parts
