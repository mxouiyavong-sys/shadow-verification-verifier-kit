# SPDX-License-Identifier: MIT
# © 2026 M.X. — Built by M.X. & the Agent GhOsT77 Team.
"""Deterministic L1 canonicalization (byte-compatible with the live Shadow Verification™ L1 digests).

L1 = strip volatile metadata, then canonical JSON:
  R1 observedAt/generatedAt/fetchedAt/checkedAt keys       R2 ts/timestamp keys
  R3 historyFrom/historyTo keys                            R5 secs/latencyMs/elapsedMs/durationMs keys
  R4 'Observed|Generated|Fetched <ISO-8601Z>' text stamps  -> '<verb> <ts>'
  R6 JSON documents embedded in string values are parsed (so R1-R5 apply inside them)
Canonical JSON = sorted keys, compact separators (',' ':'), ASCII-only escaping (json.dumps ensure_ascii).

Optional `nfc=True` additionally applies Unicode NFC to every string and key BEFORE L1. It is OFF by default because
the on-chain L1 digests were produced without it; turning it on yields a different (``L1+NFC``) digest.
"""
import hashlib
import json
import re
import unicodedata

from .constants import MAX_INPUT_BYTES, MAX_JSON_DEPTH
from .keccak import keccak256

L1_VERSION = "L1/1"
ISO = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z"
KEY_RULES = (
    re.compile(r"^(observedAt|generatedAt|fetchedAt|checkedAt)$"),
    re.compile(r"^(ts|timestamp)$"),
    re.compile(r"^(historyFrom|historyTo)$"),
    re.compile(r"^(secs|latencyMs|elapsedMs|durationMs)$"),
)
TEXT_STAMP = re.compile(r"(?i)\b(observed|generated|fetched)(\s+)" + ISO)


class InputError(ValueError):
    """Rejected input (size, depth, type). Messages are safe to show to end users."""


def _depth_ok(obj, limit):
    stack = [(obj, 1)]
    while stack:
        o, d = stack.pop()
        if d > limit:
            return False
        if isinstance(o, dict):
            stack.extend((v, d + 1) for v in o.values())
        elif isinstance(o, list):
            stack.extend((v, d + 1) for v in o)
    return True


def _reject_constant(name):
    raise InputError(f"non-finite number not allowed: {name}")


def parse_json(text, max_bytes=MAX_INPUT_BYTES, max_depth=MAX_JSON_DEPTH):
    """Strictly parse untrusted JSON text with size/depth caps. NaN/Infinity rejected."""
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
    elif isinstance(text, str):
        raw = text.encode("utf-8")
    else:
        raise InputError("input must be JSON text")
    if len(raw) > max_bytes:
        raise InputError(f"input too large ({len(raw)} bytes > {max_bytes})")
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("input must be UTF-8 JSON text") from None
    # cheap pre-check before the parser recurses: bracket nesting bound
    depth = cur = 0
    in_str = esc = False
    for ch in txt:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            cur += 1
            depth = max(depth, cur)
            if depth > max_depth:
                raise InputError(f"JSON nesting too deep (> {max_depth})")
        elif ch in "]}":
            cur -= 1
    try:
        return json.loads(txt, parse_constant=_reject_constant)
    except InputError:
        raise
    except (ValueError, RecursionError):
        raise InputError("invalid JSON") from None


def _nfc(obj):
    if isinstance(obj, dict):
        return {unicodedata.normalize("NFC", k): _nfc(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_nfc(v) for v in obj]
    if isinstance(obj, str):
        return unicodedata.normalize("NFC", obj)
    return obj


def normalize_l1(obj, _depth=0, max_depth=MAX_JSON_DEPTH * 2):
    """Return the L1-normalized copy of obj (volatile fields removed, JSON-in-string parsed)."""
    if _depth > max_depth:
        raise InputError("JSON nesting too deep")
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if any(rx.match(k) for rx in KEY_RULES):
                continue
            out[k] = normalize_l1(v, _depth + 1, max_depth)
        return out
    if isinstance(obj, list):
        return [normalize_l1(v, _depth + 1, max_depth) for v in obj]
    if isinstance(obj, str):
        s = obj
        if s[:1] in ("{", "["):
            try:
                inner = json.loads(s)
                if isinstance(inner, (dict, list)):
                    return normalize_l1(inner, _depth + 1, max_depth)
            except (ValueError, RecursionError):
                pass
        if TEXT_STAMP.search(s):
            s = TEXT_STAMP.sub(lambda m: m.group(1).lower() + m.group(2) + "<ts>", s)
        return s
    return obj


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def canonicalize(obj, nfc=False):
    """-> dict(version, canonical, canonical_bytes, sha256, keccak256). Digests are 0x-prefixed lowercase hex."""
    if not _depth_ok(obj, MAX_JSON_DEPTH):
        raise InputError(f"JSON nesting too deep (> {MAX_JSON_DEPTH})")
    src = _nfc(obj) if nfc else obj
    try:
        canon = canonical_json(normalize_l1(src))
    except ValueError as e:
        if isinstance(e, InputError):
            raise
        raise InputError("value cannot be canonicalized (non-finite number?)") from None
    b = canon.encode("ascii")
    return {
        "version": L1_VERSION + ("+NFC" if nfc else ""),
        "canonical": canon,
        "canonical_bytes": len(b),
        "sha256": "0x" + hashlib.sha256(b).hexdigest(),
        "keccak256": "0x" + keccak256(b).hex(),
    }


def canonicalize_text(text, nfc=False, max_bytes=MAX_INPUT_BYTES):
    return canonicalize(parse_json(text, max_bytes=max_bytes), nfc=nfc)
