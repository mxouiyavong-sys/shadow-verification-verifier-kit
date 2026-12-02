# SPDX-License-Identifier: MIT
# © 2026 M.X. — Built by M.X. & the Agent GhOsT77 Team.
"""Public Base Sepolia testnet deployment v2 (pauser-enabled pair; mock tokens, no real value)."""

CHAIN_ID = 84532
RPC_HOST = "sepolia.base.org"          # hard-coded: the CLI never fetches user-supplied URLs
RPC_PATH = "/"
EXPLORER = "https://sepolia.basescan.org"

CONTRACTS = {
    "VerifierBond": "0xDB7f0A02F3EC8C1E8dc5f0701c0808996BFa0F06",
    "JobEscrow": "0x4dbaAEF24E015ec06a437912d1d90145837E9fFC",
    "tGHOST77": "0xDD35c412444fB755c4699fC69736c629269E494D",
    "tUSDC": "0xE4Cd63834d15b3F8CcEfd3D2411694Ff9DFe2E1B",
}
KNOWN_PROOF_TX = "0x6e972d8d4c9fc767c49f9ef862346c9a2a21577e2bcdb97e7a40c9d23d65d2e3"   # v2 Job #1 finalizeJob (settlement + 10% slash)

# Superseded v1 pair (pre-pauser). Kept for reference only; not used by the CLI.
SUPERSEDED_V1 = {"VerifierBond": "0x03Ea22FD26851Cb35e617ef301172C84773E6603", "JobEscrow": "0xfaA019d593e7bff2F4caeFCa48aDdE726Af4c711", "proof_tx": "0xabb328d5261200484a90e871249c8e1135fc2ae6061e89ac98cc1706c383ec47"}

# DoS caps
MAX_INPUT_BYTES = 32 * 1024
MAX_JSON_DEPTH = 40
MAX_RPC_RESPONSE_BYTES = 1024 * 1024
CONNECT_TIMEOUT_S = 5
READ_TIMEOUT_S = 10
