# SPDX-License-Identifier: MIT
# © 2026 M.X. — Built by M.X. & the Agent GhOsT77 Team.
"""Read-only Base Sepolia inspectors: transactions, contract health/parameters, jobs."""
import datetime as _dt

from . import validate
from .constants import CHAIN_ID, CONTRACTS, EXPLORER, SUPERSEDED_V1
from .keccak import keccak256
from .rpc import RpcClient, RpcError

_BY_ADDR = {a.lower(): n for n, a in CONTRACTS.items()}
# v1 receipts stay inspectable and are labelled as superseded.
_BY_ADDR.update({a.lower(): n + " (v1, superseded)" for n, a in SUPERSEDED_V1.items() if n != "proof_tx"})

EVENT_SIGS = [
    # JobEscrow
    "JobCreated(uint256,address,bytes32,address[],uint256,uint64,uint64)",
    "ResultCommitted(uint256,address,bytes32)", "ResultRevealed(uint256,address,bytes32)",
    "JobFinalized(uint256,bool,bool,bytes32,uint256,uint256,uint256,uint256,uint256,uint256,uint256)",
    "NodeSlashed(uint256,address,uint256,bytes32)", "RewardCredited(address,uint256)",
    "RewardsClaimed(address,uint256)", "RewardsClaimedTo(address,address,uint256)",
    # VerifierBond
    "Staked(address,uint256,uint256)", "UnstakeRequested(address,uint256,uint64)", "Withdrawn(address,uint256)",
    "Slashed(address,uint256,uint256)", "SlashCredited(address,uint256)", "SlashClaimed(address,uint256)",
    "SlashClaimedTo(address,address,uint256)",
    # v2 pause-only guardian + OpenZeppelin Pausable
    "PauserSet(address,address)", "Paused(address)", "Unpaused(address)",
    # ERC-20
    "Transfer(address,address,uint256)", "Approval(address,address,uint256)",
]
TOPICS = {"0x" + keccak256(s.encode()).hex(): s.split("(")[0] for s in EVENT_SIGS}
JOB_STATUS = {0: "None", 1: "Open", 2: "Finalized"}


def selector(sig: str) -> str:
    return "0x" + keccak256(sig.encode()).hex()[:8]


def _int(h):
    if h is None:
        return None
    if not isinstance(h, str) or not h.startswith("0x"):
        raise RpcError("RPC returned unexpected field")
    return int(h, 16)


def _iso(ts):
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _label(addr):
    return _BY_ADDR.get((addr or "").lower())


def _tx_lists(addrs):
    return sorted({_label(a) for a in addrs if _label(a)})


def inspect_tx(tx_hash, client=None):
    tx_hash = validate.tx_hash(tx_hash)
    c = client or RpcClient()
    if _int(c.call("eth_chainId")) != CHAIN_ID:
        raise RpcError("RPC is not Base Sepolia")
    tx = c.call("eth_getTransactionByHash", [tx_hash])
    if not tx:
        return {"found": False, "tx_hash": tx_hash, "network": "Base Sepolia", "chain_id": CHAIN_ID,
                "explorer_url": f"{EXPLORER}/tx/{tx_hash}"}
    rc = c.call("eth_getTransactionReceipt", [tx_hash])
    out = {
        "found": True, "network": "Base Sepolia", "chain_id": CHAIN_ID, "tx_hash": tx_hash,
        "from": tx.get("from"), "to": tx.get("to"), "to_label": _label(tx.get("to")),
        "method_selector": (tx.get("input") or "0x")[:10],
        "explorer_url": f"{EXPLORER}/tx/{tx_hash}",
    }
    if not rc:
        out.update(status="pending")
        return out
    blk_no = _int(rc.get("blockNumber"))
    blk = c.call("eth_getBlockByNumber", [hex(blk_no), False]) or {}
    ts = _int(blk.get("timestamp")) if blk.get("timestamp") else None
    logs = []
    for lg in (rc.get("logs") or [])[:200]:
        topics = lg.get("topics") or []
        logs.append({"index": _int(lg.get("logIndex")), "address": lg.get("address"),
                     "contract": _label(lg.get("address")),
                     "event": TOPICS.get((topics[0] if topics else "").lower(), "unknown"),
                     "topics": topics[:4]})
    touched = _tx_lists([tx.get("to")] + [lg.get("address") for lg in rc.get("logs") or []])
    out.update(
        status="success" if _int(rc.get("status")) == 1 else "reverted",
        block=blk_no, timestamp=ts, timestamp_utc=_iso(ts) if ts else None,
        gas_used=_int(rc.get("gasUsed")), effective_gas_price_wei=_int(rc.get("effectiveGasPrice")),
        log_count=len(rc.get("logs") or []), logs=logs, contracts_touched=touched,
        touches_shadow_verification=any(t.split(" ")[0] in ("VerifierBond", "JobEscrow") for t in touched),
    )
    return out


def _eth_call(c, to, sig, args_hex=""):
    r = c.call("eth_call", [{"to": to, "data": selector(sig) + args_hex}, "latest"])
    if not isinstance(r, str) or not r.startswith("0x"):
        raise RpcError("eth_call returned unexpected data")
    return r[2:]


def _word(data, i):
    return data[64 * i:64 * (i + 1)]


def _addr(w):
    return validate.to_checksum("0x" + w[-40:])


def status(client=None):
    c = client or RpcClient()
    if _int(c.call("eth_chainId")) != CHAIN_ID:
        raise RpcError("RPC is not Base Sepolia")
    B, E = CONTRACTS["VerifierBond"], CONTRACTS["JobEscrow"]
    u = lambda to, sig: int(_eth_call(c, to, sig) or "0", 16)  # noqa: E731
    a = lambda to, sig: _addr(_eth_call(c, to, sig))  # noqa: E731
    code = {n: len((c.call("eth_getCode", [addr, "latest"]) or "0x")) > 2 for n, addr in CONTRACTS.items()}
    bond = {"address": B, "token": a(B, "TOKEN()"), "min_bond_raw": u(B, "MIN_BOND()"),
            "unbond_cooldown_s": u(B, "UNBOND_COOLDOWN()"), "escrow": a(B, "escrow()"),
            "owner": a(B, "owner()"), "treasury": a(B, "treasury()"), "paused": bool(u(B, "paused()")),
            "pauser": a(B, "pauser()")}
    esc = {"address": E, "payment_token": a(E, "PAYMENT_TOKEN()"), "bond": a(E, "BOND()"),
           "next_job_id": u(E, "nextJobId()"), "min_fee_raw": u(E, "MIN_FEE()"),
           "finalize_delay_s": u(E, "FINALIZE_DELAY()"), "slash_mismatch_bps": u(E, "SLASH_MISMATCH_BPS()"),
           "slash_noreveal_bps": u(E, "SLASH_NOREVEAL_BPS()"), "slash_canary_bps": u(E, "SLASH_CANARY_BPS()"),
           "owner": a(E, "owner()"), "job_coordinator": a(E, "jobCoordinator()"),
           "treasury": a(E, "treasury()"), "audit_pool": a(E, "auditPool()"), "paused": bool(u(E, "paused()")),
           "pauser": a(E, "pauser()")}
    pad = lambda addr: addr[2:].lower().rjust(64, "0")  # noqa: E731
    esc["escrowed_payment_token_raw"] = int(_eth_call(c, CONTRACTS["tUSDC"], "balanceOf(address)", pad(E)), 16)
    bond["bonded_token_balance_raw"] = int(_eth_call(c, CONTRACTS["tGHOST77"], "balanceOf(address)", pad(B)), 16)
    checks = {
        "all_contracts_have_code": all(code.values()),
        "bond_escrow_wired": bond["escrow"].lower() == E.lower(),
        "escrow_bond_wired": esc["bond"].lower() == B.lower(),
        "bond_token_is_tGHOST77": bond["token"].lower() == CONTRACTS["tGHOST77"].lower(),
        "payment_token_is_tUSDC": esc["payment_token"].lower() == CONTRACTS["tUSDC"].lower(),
    }
    return {"network": "Base Sepolia", "chain_id": CHAIN_ID, "healthy": all(checks.values()), "checks": checks,
            "has_code": code, "VerifierBond": bond, "JobEscrow": esc}


def job(job_id, client=None):
    job_id = validate.uint256(job_id, "job id")
    c = client or RpcClient()
    E = CONTRACTS["JobEscrow"]
    try:
        d = _eth_call(c, E, "getJob(uint256)", hex(job_id)[2:].rjust(64, "0"))
    except RpcError:
        return {"job_id": job_id, "exists": False}
    if len(d) < 64 * 8:
        return {"job_id": job_id, "exists": False}
    off = int(_word(d, 6), 16) // 32
    n = int(_word(d, off), 16)
    if n > 32:
        raise RpcError("unexpected committee size")
    committee = [_addr(_word(d, off + 1 + i)) for i in range(n)]
    st = int(_word(d, 1), 16)
    reveal_deadline = int(_word(d, 5), 16)
    return {"job_id": job_id, "exists": True, "client": _addr(_word(d, 0)), "status": JOB_STATUS.get(st, str(st)),
            "fee_raw": int(_word(d, 2), 16), "spec_hash": "0x" + _word(d, 3),
            "commit_deadline": int(_word(d, 4), 16), "reveal_deadline": reveal_deadline, "committee": committee}
