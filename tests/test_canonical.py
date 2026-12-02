# © 2026 M.X. — Built by M.X. & the Agent GhOsT77 Team.
import hashlib
import json
import os

import pytest

from shadow_verifier.canonical import InputError, canonicalize, canonicalize_text, parse_json
from shadow_verifier.keccak import keccak256, keccak256_pure

VEC = os.path.join(os.path.dirname(__file__), "vectors")
# The L1 digest both honest verifiers revealed on Base Sepolia: v2 Job #1 (revealResult tx 0xacfe73de…) and
# superseded v1 Job #2 (revealResult tx 0x5d32b46a…).
ONCHAIN_L1_DIGEST = "0x099852802a28213094b7f2e1a35d75e13b92f93ef6e2207a7843b537661bb780"


def test_matches_onchain_job2_digest():
    with open(os.path.join(VEC, "token_due_diligence_output.json")) as fh:
        r = canonicalize(json.load(fh))
    assert r["sha256"] == ONCHAIN_L1_DIGEST
    assert r["version"] == "L1/1"
    assert r["canonical_bytes"] == len(r["canonical"].encode())


def test_sorted_compact_ascii():
    r = canonicalize({"b": 1, "a": [1, 2, {"z": None, "y": True}], "é": "ü"})
    assert r["canonical"] == '{"a":[1,2,{"y":true,"z":null}],"b":1,"\\u00e9":"\\u00fc"}'
    assert r["sha256"] == "0x" + hashlib.sha256(r["canonical"].encode()).hexdigest()
    assert r["keccak256"] == "0x" + keccak256(r["canonical"].encode()).hex()


def test_key_order_and_whitespace_invariance():
    a = canonicalize_text('{"x": 1, "y": [1, 2]}')
    b = canonicalize_text('{\n  "y":[1,2],\n "x":1}')
    assert a == b


def test_volatile_fields_stripped():
    base = {"verdict": "ok", "score": 7}
    noisy = {"verdict": "ok", "score": 7, "observedAt": "2026-01-01T00:00:00Z", "ts": 123, "latencyMs": 9,
             "historyFrom": "x", "historyTo": "y", "generatedAt": "z", "secs": 1.5}
    assert canonicalize(base)["sha256"] == canonicalize(noisy)["sha256"]


def test_text_stamp_and_json_in_string():
    a = {"note": "Observed 2026-12-01T10:00:00Z by node", "blob": json.dumps({"k": 1, "fetchedAt": "t1"})}
    b = {"note": "observed 2026-12-02T11:11:11.5Z by node", "blob": json.dumps({"fetchedAt": "t2", "k": 1})}
    assert canonicalize(a)["sha256"] == canonicalize(b)["sha256"]
    assert '"note":"observed <ts> by node"' in canonicalize(a)["canonical"]


def test_nested_values_not_stripped_unless_key_matches():
    assert "timestampish" in canonicalize({"timestampish": 1})["canonical"]


def test_nfc_optional_and_distinct():
    decomposed = {"name": "Cafe\u0301"}
    composed = {"name": "Caf\u00e9"}
    assert canonicalize(decomposed)["sha256"] != canonicalize(composed)["sha256"]          # default = on-chain L1
    assert canonicalize(decomposed, nfc=True)["sha256"] == canonicalize(composed, nfc=True)["sha256"]
    assert canonicalize(composed, nfc=True)["version"] == "L1/1+NFC"


def test_number_types_preserved():
    assert canonicalize({"a": 1.0, "b": 1})["canonical"] == '{"a":1.0,"b":1}'


@pytest.mark.parametrize("bad", ["NaN", '{"a": Infinity}', '{"a": -Infinity}'])
def test_non_finite_rejected(bad):
    with pytest.raises(InputError):
        canonicalize_text(bad)


@pytest.mark.parametrize("bad", ["", "{", "{'a':1}", "[1,]", b"\xff\xfe"])
def test_invalid_json_rejected(bad):
    with pytest.raises(InputError):
        parse_json(bad)


def test_size_cap():
    big = json.dumps({"x": "a" * (32 * 1024)})
    with pytest.raises(InputError, match="too large"):
        canonicalize_text(big)
    ok = json.dumps({"x": "a" * (32 * 1024 - 20)})
    assert canonicalize_text(ok)["canonical_bytes"] > 32000


def test_depth_cap_text_and_object():
    with pytest.raises(InputError, match="deep"):
        parse_json("[" * 41 + "]" * 41)
    assert parse_json("[" * 40 + "]" * 40) is not None
    deep = cur = []
    for _ in range(60):
        nxt = []
        cur.append(nxt)
        cur = nxt
    with pytest.raises(InputError):
        canonicalize(deep)


def test_brackets_inside_strings_do_not_count_toward_depth():
    assert parse_json(json.dumps({"s": "[" * 500})) == {"s": "[" * 500}


def test_json_bomb_in_string_is_bounded():
    s = "[" * 2000 + "]" * 2000          # fits in 32 KB, nested JSON hidden in a string value
    r = canonicalize_text(json.dumps({"blob": s}))
    assert r["canonical_bytes"] > 0      # parsed-or-kept, never crashes


@pytest.mark.parametrize("msg", [b"", b"abc", b"a" * 135, b"a" * 136, b"a" * 137, os.urandom(1000)])
def test_pure_keccak_matches_backend(msg):
    assert keccak256_pure(msg) == keccak256(msg)


def test_keccak_known_vector():
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
