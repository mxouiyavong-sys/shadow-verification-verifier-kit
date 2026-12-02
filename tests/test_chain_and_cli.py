# © 2026 M.X. — Built by M.X. & the Agent GhOsT77 Team.
import json

import pytest

from shadow_verifier import chain, cli, rpc
from shadow_verifier.canonical import InputError
from shadow_verifier.constants import CONTRACTS, KNOWN_PROOF_TX

E = CONTRACTS["JobEscrow"].lower()
B = CONTRACTS["VerifierBond"].lower()


def fake_transport(responses):
    def t(body):
        req = json.loads(body)
        res = responses[req["method"]]
        res = res(req["params"]) if callable(res) else res
        return json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}).encode()
    return t


def mock_client(status="0x1"):
    topic = next(k for k, v in chain.TOPICS.items() if v == "JobFinalized")
    return rpc.RpcClient(fake_transport({
        "eth_chainId": "0x14a34",
        "eth_getTransactionByHash": {"from": "0x" + "ab" * 20, "to": E, "input": "0x832a153d" + "00" * 32},
        "eth_getTransactionReceipt": {"status": status, "blockNumber": "0x10", "gasUsed": "0x5208",
                                      "effectiveGasPrice": "0x1", "logs": [
                                          {"address": E, "topics": [topic], "logIndex": "0x0"},
                                          {"address": B, "topics": ["0x" + "00" * 32], "logIndex": "0x1"}]},
        "eth_getBlockByNumber": {"timestamp": "0x6553f100"},
    }))


def test_inspect_tx_mocked():
    r = chain.inspect_tx(KNOWN_PROOF_TX, client=mock_client())
    assert r["status"] == "success" and r["block"] == 16 and r["gas_used"] == 21000
    assert r["contracts_touched"] == ["JobEscrow", "VerifierBond"]
    assert r["touches_shadow_verification"] is True
    assert r["logs"][0]["event"] == "JobFinalized" and r["logs"][1]["event"] == "unknown"
    assert r["timestamp_utc"].endswith("Z")
    assert r["explorer_url"].startswith("https://sepolia.basescan.org/tx/0x")


def test_inspect_tx_reverted_and_not_found():
    assert chain.inspect_tx(KNOWN_PROOF_TX, client=mock_client("0x0"))["status"] == "reverted"
    c = rpc.RpcClient(fake_transport({"eth_chainId": "0x14a34", "eth_getTransactionByHash": None}))
    assert chain.inspect_tx(KNOWN_PROOF_TX, client=c)["found"] is False


def test_wrong_chain_refused():
    c = rpc.RpcClient(fake_transport({"eth_chainId": "0x2105"}))
    with pytest.raises(rpc.RpcError, match="not Base Sepolia"):
        chain.inspect_tx(KNOWN_PROOF_TX, client=c)


def test_rpc_method_allowlist():
    c = rpc.RpcClient(lambda b: b"{}")
    for m in ("eth_sendRawTransaction", "eth_sendTransaction", "personal_sign", "debug_traceTransaction"):
        with pytest.raises(rpc.RpcError, match="not allowed"):
            c.call(m)


def test_rpc_response_cap_and_bad_json():
    with pytest.raises(rpc.RpcError, match="1 MB"):
        rpc.RpcClient(lambda b: b" " * (1024 * 1024 + 1)).call("eth_chainId")
    with pytest.raises(rpc.RpcError, match="invalid JSON"):
        rpc.RpcClient(lambda b: b"<html>").call("eth_chainId")


def test_rpc_error_is_sanitized():
    t = lambda b: json.dumps({"error": {"code": -32000, "message": "/secret/path stack trace"}}).encode()  # noqa
    with pytest.raises(rpc.RpcError) as ei:
        rpc.RpcClient(t).call("eth_chainId")
    assert "secret" not in str(ei.value) and "-32000" in str(ei.value)


def test_rpc_host_is_constant():
    import inspect
    src = inspect.getsource(rpc)
    assert 'RPC_HOST, 443' in src and "urlopen" not in src


def test_bad_tx_hash_rejected():
    with pytest.raises(InputError):
        chain.inspect_tx("0xabc")


def test_cli_canonicalize_and_commit(tmp_path, capsys):
    f = tmp_path / "o.json"
    f.write_text('{"b":2,"a":1,"ts":5}')
    assert cli.main(["canonicalize", str(f)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["canonical"] == '{"a":1,"b":2}'
    assert cli.main(["commit", "--job-id", "2", "--node", "0xBc082bb8a6Ac5487A5D2b15cC9d7d6F2CFB8624C",
                     "--input", str(f), "--save", str(tmp_path / "s.json")]) == 0
    rec = json.loads(capsys.readouterr().out)
    assert rec["result_hash"] == out["sha256"] and len(rec["salt"]) == 66


def test_cli_errors_are_clean(tmp_path, capsys):
    assert cli.main(["verify-tx", "0x1"]) == 2
    assert cli.main(["commit", "--job-id", "x", "--node", "0x0", "--result-hash", "0x0"]) == 2
    f = tmp_path / "big.json"
    f.write_text('"' + "a" * 40000 + '"')
    assert cli.main(["canonicalize", str(f)]) == 2
    assert cli.main(["canonicalize", str(tmp_path / "missing.json")]) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err and str(tmp_path) not in err.replace("missing.json", "")


# ------------------------------------------------------------------ live, read-only (pytest --live)
@pytest.mark.live
def test_live_known_proof_tx():
    r = chain.inspect_tx(KNOWN_PROOF_TX)
    assert r["status"] == "success" and r["to_label"] == "JobEscrow"
    assert r["touches_shadow_verification"] and "JobFinalized" in [lg["event"] for lg in r["logs"]]


@pytest.mark.live
def test_live_status_healthy():
    s = chain.status()
    assert s["healthy"] and s["JobEscrow"]["next_job_id"] >= 2
    assert not s["JobEscrow"]["paused"] and not s["VerifierBond"]["paused"]
    assert s["JobEscrow"]["pauser"] == s["VerifierBond"]["pauser"] != "0x" + "0" * 40
    assert s["JobEscrow"]["escrowed_payment_token_raw"] == 0


@pytest.mark.live
def test_live_commit_matches_contract_view():
    from tests.test_commit import EXPECTED, JOB, NODE, RESULT, SALT
    from shadow_verifier import commit
    c = rpc.RpcClient()
    data = (chain.selector("commitHashFor(uint256,address,bytes32,bytes32)") + hex(JOB)[2:].rjust(64, "0")
            + NODE[2:].lower().rjust(64, "0") + RESULT[2:] + SALT[2:])
    onchain = c.call("eth_call", [{"to": CONTRACTS["JobEscrow"], "data": data}, "latest"])
    assert onchain == EXPECTED == commit.commit_hash(JOB, NODE, RESULT, SALT)
    commit_of = chain.selector("commitOf(uint256,address)") + hex(JOB)[2:].rjust(64, "0") + NODE[2:].lower().rjust(64, "0")
    assert c.call("eth_call", [{"to": CONTRACTS["JobEscrow"], "data": commit_of}, "latest"]) == EXPECTED
