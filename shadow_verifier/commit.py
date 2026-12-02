# SPDX-License-Identifier: MIT
# © 2026 M.X. — Built by M.X. & the Agent GhOsT77 Team.
"""Sealed commit hashes, byte-identical to JobEscrow._commitHash:

    keccak256(abi.encodePacked(block.chainid, address(JobEscrow), jobId, node, resultHash, salt))
    = keccak256( uint256(32B) | address(20B) | uint256(32B) | address(20B) | bytes32 | bytes32 )   -> 168 bytes

The salt comes from the OS CSPRNG (`secrets`). Never reuse a salt; keep it private until you reveal.
"""
import json
import os
import secrets

from . import validate
from .constants import CHAIN_ID, CONTRACTS
from .keccak import keccak256


def encode_packed(chain_id: int, escrow: str, job_id: int, node: str, result_hash: str, salt: str) -> bytes:
    escrow = validate.address(escrow)
    node = validate.address(node)
    result_hash = validate.bytes32(result_hash, "result hash")
    salt = validate.bytes32(salt, "salt")
    chain_id = validate.uint256(chain_id, "chain id")
    job_id = validate.uint256(job_id, "job id")
    return (chain_id.to_bytes(32, "big") + bytes.fromhex(escrow[2:]) + job_id.to_bytes(32, "big")
            + bytes.fromhex(node[2:]) + bytes.fromhex(result_hash[2:]) + bytes.fromhex(salt[2:]))


def commit_hash(job_id, node, result_hash, salt, chain_id=CHAIN_ID, escrow=CONTRACTS["JobEscrow"]) -> str:
    return "0x" + keccak256(encode_packed(chain_id, escrow, job_id, node, result_hash, salt)).hex()


def new_salt() -> str:
    return "0x" + secrets.token_bytes(32).hex()


def make_commit(job_id, node, result_hash, salt=None, chain_id=CHAIN_ID, escrow=CONTRACTS["JobEscrow"]):
    salt = validate.bytes32(salt, "salt") if salt else new_salt()
    return {
        "chain_id": validate.uint256(chain_id, "chain id"),
        "escrow": validate.address(escrow),
        "job_id": validate.uint256(job_id, "job id"),
        "node": validate.address(node),
        "result_hash": validate.bytes32(result_hash, "result hash"),
        "salt": salt,
        "commit_hash": commit_hash(job_id, node, result_hash, salt, chain_id, escrow),
    }


def save_secret(path: str, record: dict) -> str:
    """Write the reveal secret to a NEW file with mode 0600 (refuses to overwrite or follow symlinks)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(record, fh, indent=2, sort_keys=True)
    os.chmod(path, 0o600)
    return path
