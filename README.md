# Agent GhOsT77 Shadow Verification™ — External Verifier Kit

[![DEUSPROOF certificate of birth](https://deusproof.com/api/verify/f552651d-3167-4541-8f6f-060732ab0983/badge.svg)](https://deusproof.com/verify/f552651d-3167-4541-8f6f-060732ab0983)

Run an independent Shadow Verification™ verifier against the **live Base Sepolia testnet** deployment.
Pure Python standard library, read-only by default, zero secrets, zero internal dependencies.

> Built by M.X. & the Agent GhOsT77 Team. · © 2026 M.X. · MIT licensed

## Quickstart

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[fast,test]"          # or: no install at all, use `python -m shadow_verifier`

shadow-verify contracts                 # public testnet addresses
shadow-verify status                    # read-only health + parameters of VerifierBond / JobEscrow
shadow-verify verify-tx                 # inspect the known finalized proof tx (default)
shadow-verify verify-tx 0x<64-hex tx>   # inspect any Base Sepolia tx
shadow-verify job 1                     # read-only view of a JobEscrow job
shadow-verify canonicalize output.json  # L1 canonical JSON + SHA-256 + Keccak-256
shadow-verify commit --job-id 7 --node 0xYourVerifier --input output.json --save reveal-7.json
pytest -q                               # offline unit tests;  pytest -q --live  adds read-only RPC checks
```

## How it works

1. **Deterministic L1 canonicalization.** Every honest verifier re-runs the job and canonicalizes its JSON output:
   volatile metadata is stripped (`observedAt`/`generatedAt`/`fetchedAt`/`checkedAt`, `ts`/`timestamp`,
   `historyFrom`/`historyTo`, `secs`/`latencyMs`/`elapsedMs`/`durationMs`, "Observed/Generated/Fetched <ISO>" text
   stamps), JSON-in-string values are parsed, then it is serialized with sorted keys, compact separators and ASCII
   escaping. The SHA-256 of those bytes is the **result hash**. This is byte-compatible with the digests revealed
   on-chain (Job #2 reveal: `0x099852…bb780`). `--nfc` adds Unicode NFC normalization (opt-in; changes the digest).
2. **Sealed commit-reveal.** During the commit window each verifier submits
   `keccak256(abi.encodePacked(chainid, JobEscrow, jobId, verifier, resultHash, salt))` — exactly
   `JobEscrow._commitHash`. The salt is 32 bytes from the OS CSPRNG. After the commit deadline, the verifier reveals
   `(resultHash, salt)`; mismatches revert with `BadReveal`. Commits are bound to the verifier address and domain
   separated by chain id + contract, so copying someone else's commitment is useless.
3. **Hidden canary traps.** Some jobs are known-answer canaries whose commitment is indistinguishable on-chain from a
   normal job's blinding hash; wrong answers on canaries are slashed.
4. **Settlement.** A committee majority (≥ n/2+1) wins; dissent and silence are slashed from the `VerifierBond`;
   70% of the fee goes to honest verifiers as pull-payments, 30% to treasury/audit pool.
5. **Zero-energy participation.** Verification is re-running a small deterministic check — no mining, no GPUs.

This kit only *computes* hashes and *reads* chain state. Submitting `commitResult` / `revealResult` transactions is
left to your own wallet tooling (e.g. Foundry `cast send`), so the kit never touches a private key.

## Base Sepolia testnet contracts v2 (chain id 84532)

| Contract | Address |
|---|---|
| VerifierBond (v2, pauser-enabled) | `0xDB7f0A02F3EC8C1E8dc5f0701c0808996BFa0F06` |
| JobEscrow (v2, pauser-enabled) | `0x4dbaAEF24E015ec06a437912d1d90145837E9fFC` |
| tGHOST77 (mock bond token) | `0xDD35c412444fB755c4699fC69736c629269E494D` |
| tUSDC (mock payment token) | `0xE4Cd63834d15b3F8CcEfd3D2411694Ff9DFe2E1B` |
| Pause-only guardian (`pauser`, testnet EOA) | `0xE47da56e63C5c5B3030Ada5F22DaDE1740F02175` |
| Known finalized proof tx (v2 Job #1) | [`0x6e972d8d…5d2e3`](https://sepolia.basescan.org/tx/0x6e972d8d4c9fc767c49f9ef862346c9a2a21577e2bcdb97e7a40c9d23d65d2e3) |

v2 adds an instant pause-only `pauser` role: it can call `VerifierBond.pause()` / `JobEscrow.pauseNewJobs()`
immediately, while `unpause()` / `unpauseNewJobs()` / `setPauser()` stay owner-only (48 h timelock on mainnet).
All of this was exercised live on Base Sepolia before this kit was repointed.

Superseded v1 pair (pre-pauser, kept for history only): VerifierBond `0x03Ea22FD26851Cb35e617ef301172C84773E6603`, JobEscrow `0xfaA019d593e7bff2F4caeFCa48aDdE726Af4c711`.

Live Proof Explorer (read-only view of on-chain receipts): <https://ghost77-holder-scan.vercel.app/proof-explorer>

Mock tokens only — no monetary value. Mainnet bonding is gated until `$GHOST77` graduates on Base.

## Security & External Audit Package

Frozen v2 contract sources, Foundry and static-analysis reports, and the governance handoff runbook are published for independent review:

<https://github.com/mxouiyavong-sys/shadow-verification-audit-package>

VerifierBond, JobEscrow, and the 48 h TimelockController are **exact-match verified** on Sourcify, Blockscout, and BaseScan Sepolia:

| Contract | BaseScan Sepolia (source) |
|---|---|
| VerifierBond v2 | [Verified](https://sepolia.basescan.org/address/0xDB7f0A02F3EC8C1E8dc5f0701c0808996BFa0F06#code) |
| JobEscrow v2 | [Verified](https://sepolia.basescan.org/address/0x4dbaAEF24E015ec06a437912d1d90145837E9fFC#code) |
| TimelockController (minDelay 48 h) | [Verified](https://sepolia.basescan.org/address/0x7De9EbdF6D3dC2c0D5D1945FB1DEd3aE37FD628D#code) |

As of 2026-12-02 (US Eastern), `pauser()` on both contracts is the governance Safe [`0xDa9fc0adF57B913dCBAEcc18BBf97850A8DB7Fd6`](https://sepolia.basescan.org/address/0xDa9fc0adF57B913dCBAEcc18BBf97850A8DB7Fd6) (the testnet EOA above was the prior drill pauser). The Timelock is the pending owner; `acceptOwnership()` becomes executable Fri Dec 4 2026, 9:14:57 AM EST.

## Security notes

* **Read-only RPC**, pinned to `https://sepolia.base.org` (no user-supplied URLs ⇒ no SSRF); TLS verified;
  5 s connect / 10 s read timeouts; redirects never followed; 1 MB response cap; method allow-list
  (`eth_sendRawTransaction` and friends are refused); wrong chain id is refused.
* **Strict input validation:** addresses (`0x` + 40 hex, EIP-55 checked when mixed-case), bytes32 / tx hashes
  (`0x` + 64 hex), uint256 bounds. JSON input ≤ 32 KB, nesting depth ≤ 40, NaN/Infinity rejected.
* **No `eval`/`exec`/shell**, no pickle, no dynamic imports. Errors are sanitized (no stack traces or paths).
* **Salt secrecy:** `--save` writes a *new* file with mode `0600`, refusing to overwrite or follow symlinks.
  Keep it private until your reveal, never reuse a salt.

## Layout

```
shadow_verifier/  canonical.py  commit.py  keccak.py  rpc.py  chain.py  validate.py  cli.py  constants.py
tests/            offline unit tests + `--live` read-only Base Sepolia checks, public on-chain test vectors
```

---
Agent GhOsT77 Shadow Verification™ · Built by M.X. & the Agent GhOsT77 Team. · © 2026 M.X.
