# © 2026 M.X. — Built by M.X. & the Agent GhOsT77 Team.
import json
import os
import stat

import pytest

from shadow_verifier import commit, validate
from shadow_verifier.canonical import InputError
from shadow_verifier.constants import CONTRACTS

# Public vector from Base Sepolia Job #2: honest-1's revealResult tx 0x5d32b46a… exposed (resultHash, salt);
# JobEscrow.commitOf(2, honest-1) on-chain == EXPECTED. Matching it proves byte-identical abi.encodePacked.
NODE = "0xBc082bb8a6Ac5487A5D2b15cC9d7d6F2CFB8624C"
RESULT = "0x099852802a28213094b7f2e1a35d75e13b92f93ef6e2207a7843b537661bb780"
SALT = "0x1c3032391706b7f9db2ff8ef82132d71e773816481bc9d3df9e12a08d723b5aa"
EXPECTED = "0xaff283195e65ea7ea0cd906bebb61a248aa7a0dcd010779fe21044a32c082fc8"


def test_commit_matches_onchain_commitOf():
    assert commit.commit_hash(2, NODE, RESULT, SALT) == EXPECTED


def test_packed_layout_is_168_bytes():
    b = commit.encode_packed(84532, CONTRACTS["JobEscrow"], 2, NODE, RESULT, SALT)
    assert len(b) == 32 + 20 + 32 + 20 + 32 + 32
    assert b[:32] == (84532).to_bytes(32, "big")
    assert b[32:52].hex() == CONTRACTS["JobEscrow"][2:].lower()


def test_commit_binds_every_field():
    other = {"job_id": 3, "node": "0xbD7670b4b93ceB8bd39ceAaf58Afd20CC72061B0",
             "result_hash": "0x" + "11" * 32, "salt": "0x" + "22" * 32}
    for k, v in other.items():
        args = {"job_id": 2, "node": NODE, "result_hash": RESULT, "salt": SALT, k: v}
        assert commit.commit_hash(**args) != EXPECTED
    assert commit.commit_hash(2, NODE, RESULT, SALT, chain_id=8453) != EXPECTED       # domain separation
    assert commit.commit_hash(2, NODE, RESULT, SALT, escrow=CONTRACTS["VerifierBond"]) != EXPECTED


def test_lowercase_address_accepted():
    assert commit.commit_hash(2, NODE.lower(), RESULT, SALT) == EXPECTED


def test_salt_is_random_32_bytes():
    s = {commit.new_salt() for _ in range(64)}
    assert len(s) == 64 and all(len(x) == 66 for x in s)


@pytest.mark.parametrize("bad", ["0x123", "BC082bb8a6Ac5487A5D2b15cC9d7d6F2CFB8624C", "0x" + "g" * 40,
                                 "0xBC082bb8a6Ac5487A5D2b15cC9d7d6F2CFB8624C", 123, None])
def test_bad_address_rejected(bad):
    with pytest.raises(InputError):
        validate.address(bad)


@pytest.mark.parametrize("bad", ["-1", "1e3", "0x10", str(2 ** 256), "1" * 78, ""])
def test_bad_uint_rejected(bad):
    with pytest.raises(InputError):
        validate.uint256(bad)


def test_save_secret_mode_600_and_no_overwrite(tmp_path):
    p = tmp_path / "reveal.json"
    rec = commit.make_commit(2, NODE, RESULT, SALT)
    commit.save_secret(str(p), rec)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert json.loads(p.read_text())["commit_hash"] == EXPECTED
    with pytest.raises(FileExistsError):
        commit.save_secret(str(p), rec)


def test_save_secret_refuses_symlink(tmp_path):
    target = tmp_path / "t"
    target.write_text("x")
    link = tmp_path / "l"
    link.symlink_to(target)
    with pytest.raises(OSError):
        commit.save_secret(str(link), {"a": 1})
    assert target.read_text() == "x"
