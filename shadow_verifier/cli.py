# SPDX-License-Identifier: MIT
# © 2026 M.X. — Built by M.X. & the Agent GhOsT77 Team.
"""shadow-verify — Agent GhOsT77 Shadow Verification™ external verifier CLI (Base Sepolia, read-only)."""
import argparse
import json
import sys

from . import __version__, chain, commit as _commit
from .canonical import InputError, canonicalize_text
from .constants import CONTRACTS, KNOWN_PROOF_TX, MAX_INPUT_BYTES
from .rpc import RpcError

FOOTER = "© 2026 M.X. — Built by M.X. & the Agent GhOsT77 Team."


def _read_input(path):
    if path in (None, "-"):
        data = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    else:
        with open(path, "rb") as fh:
            data = fh.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise InputError(f"input too large (> {MAX_INPUT_BYTES} bytes)")
    return data


def _emit(obj):
    print(json.dumps(obj, indent=2, sort_keys=True))


def main(argv=None):
    p = argparse.ArgumentParser(prog="shadow-verify", description=__doc__, epilog=FOOTER)
    p.add_argument("--version", action="version", version=f"shadow-verify {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("canonicalize", help="L1-canonicalize a JSON document (file or '-' for stdin)")
    c.add_argument("input", nargs="?", default="-")
    c.add_argument("--nfc", action="store_true", help="also apply Unicode NFC (changes digest; off = on-chain L1)")
    c.add_argument("--digest-only", action="store_true", help="omit the canonical JSON text from output")

    m = sub.add_parser("commit", help="build a sealed commit hash for JobEscrow.commitResult")
    m.add_argument("--job-id", required=True)
    m.add_argument("--node", required=True, help="your verifier address (msg.sender of commitResult)")
    m.add_argument("--result-hash", help="0x-bytes32 result digest (sha256 of L1 canonical JSON)")
    m.add_argument("--input", help="JSON file to canonicalize and use its L1 sha256 as result hash")
    m.add_argument("--salt", help="reuse an existing 0x-bytes32 salt (default: fresh CSPRNG salt)")
    m.add_argument("--save", metavar="PATH", help="write the reveal secret to a NEW file, mode 0600")

    v = sub.add_parser("verify-tx", help="inspect a Base Sepolia transaction (read-only)")
    v.add_argument("tx_hash", nargs="?", default=KNOWN_PROOF_TX)

    sub.add_parser("status", help="read-only health/parameters of VerifierBond + JobEscrow")
    j = sub.add_parser("job", help="read-only view of one JobEscrow job")
    j.add_argument("job_id")
    sub.add_parser("contracts", help="print the public testnet contract addresses")

    a = p.parse_args(argv)
    try:
        if a.cmd == "canonicalize":
            r = canonicalize_text(_read_input(a.input), nfc=a.nfc)
            if a.digest_only:
                r.pop("canonical")
            _emit(r)
        elif a.cmd == "commit":
            if bool(a.result_hash) == bool(a.input):
                raise InputError("pass exactly one of --result-hash or --input")
            rh = a.result_hash or canonicalize_text(_read_input(a.input))["sha256"]
            rec = _commit.make_commit(a.job_id, a.node, rh, a.salt)
            if a.save:
                _commit.save_secret(a.save, rec)
                print(f"reveal secret saved (mode 600): {a.save}", file=sys.stderr)
            else:
                print("WARNING: keep the salt private until you reveal; it is printed only once.", file=sys.stderr)
            _emit(rec)
        elif a.cmd == "verify-tx":
            _emit(chain.inspect_tx(a.tx_hash))
        elif a.cmd == "status":
            _emit(chain.status())
        elif a.cmd == "job":
            _emit(chain.job(a.job_id))
        elif a.cmd == "contracts":
            _emit({"network": "Base Sepolia (84532)", **CONTRACTS})
    except (InputError, RpcError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except FileExistsError:
        print("error: refusing to overwrite an existing file", file=sys.stderr)
        return 2
    except OSError:
        print("error: could not read/write the given file", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
