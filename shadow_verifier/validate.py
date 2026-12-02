# SPDX-License-Identifier: MIT
# © 2026 M.X. — Built by M.X. & the Agent GhOsT77 Team.
"""Strict validators for untrusted CLI / API input."""
import re

from .canonical import InputError
from .keccak import keccak256

_ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")
_B32 = re.compile(r"^0x[0-9a-fA-F]{64}$")
_UINT = re.compile(r"^[0-9]{1,77}$")


def to_checksum(addr: str) -> str:
    a = addr[2:].lower()
    h = keccak256(a.encode()).hex()
    return "0x" + "".join(c.upper() if int(h[i], 16) >= 8 else c for i, c in enumerate(a))


def address(v) -> str:
    if not isinstance(v, str) or not _ADDR.match(v):
        raise InputError("invalid address: expected 0x + 40 hex chars")
    body = v[2:]
    if body != body.lower() and body != body.upper() and to_checksum(v) != v:
        raise InputError("invalid address checksum (EIP-55)")
    return to_checksum(v)


def bytes32(v, what="value") -> str:
    if not isinstance(v, str) or not _B32.match(v):
        raise InputError(f"invalid {what}: expected 0x + 64 hex chars")
    return v.lower()


def tx_hash(v) -> str:
    return bytes32(v, "transaction hash")


def uint256(v, what="integer") -> int:
    s = str(v)
    if not _UINT.match(s):
        raise InputError(f"invalid {what}: expected a non-negative decimal integer")
    n = int(s)
    if n >= 2 ** 256:
        raise InputError(f"invalid {what}: exceeds uint256")
    return n
