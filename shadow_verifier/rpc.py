# SPDX-License-Identifier: MIT
# © 2026 M.X. — Built by M.X. & the Agent GhOsT77 Team.
"""Minimal read-only JSON-RPC client pinned to https://sepolia.base.org.

* host is a constant (no user-supplied URLs => no SSRF), TLS verified
* 5 s connect / 10 s read timeouts, redirects never followed, 1 MB response cap
* only an allow-list of read-only methods can be called
"""
import http.client
import json
import ssl

from .constants import CONNECT_TIMEOUT_S, MAX_RPC_RESPONSE_BYTES, READ_TIMEOUT_S, RPC_HOST, RPC_PATH

READ_ONLY_METHODS = frozenset({
    "eth_chainId", "eth_blockNumber", "eth_getTransactionByHash", "eth_getTransactionReceipt",
    "eth_getBlockByNumber", "eth_call", "eth_getCode", "eth_getBalance",
})


class RpcError(RuntimeError):
    """Sanitized RPC failure (safe to display)."""


class RpcClient:
    def __init__(self, transport=None):
        self._transport = transport or self._https_post
        self._id = 0

    @staticmethod
    def _https_post(body: bytes) -> bytes:
        conn = http.client.HTTPSConnection(RPC_HOST, 443, timeout=CONNECT_TIMEOUT_S,
                                           context=ssl.create_default_context())
        try:
            conn.connect()
            conn.sock.settimeout(READ_TIMEOUT_S)
            conn.request("POST", RPC_PATH, body=body, headers={
                "Content-Type": "application/json", "Accept": "application/json",
                "User-Agent": "shadow-verifier/0.3"})
            resp = conn.getresponse()
            if resp.status != 200:          # 3xx is NOT followed
                raise RpcError(f"RPC HTTP status {resp.status}")
            data = resp.read(MAX_RPC_RESPONSE_BYTES + 1)
            if len(data) > MAX_RPC_RESPONSE_BYTES:
                raise RpcError("RPC response exceeds 1 MB cap")
            return data
        except RpcError:
            raise
        except (OSError, http.client.HTTPException):
            raise RpcError("RPC unreachable or timed out") from None
        finally:
            conn.close()

    def call(self, method, params=None):
        if method not in READ_ONLY_METHODS:
            raise RpcError("method not allowed (read-only client)")
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or []}).encode()
        raw = self._transport(body)
        if len(raw) > MAX_RPC_RESPONSE_BYTES:
            raise RpcError("RPC response exceeds 1 MB cap")
        try:
            msg = json.loads(raw)
        except ValueError:
            raise RpcError("RPC returned invalid JSON") from None
        if not isinstance(msg, dict):
            raise RpcError("RPC returned unexpected payload")
        if msg.get("error"):
            err = msg["error"]
            code = err.get("code") if isinstance(err, dict) else None
            raise RpcError(f"RPC error{f' {code}' if isinstance(code, int) else ''}")
        return msg.get("result")
