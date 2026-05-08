"""
common.py  –  Shared constants, file paths, and socket utilities.

All three processes (Election Authority, Voting Server, Voter) import
this module so that protocol details live in one place.

Socket protocol
---------------
Messages are framed with a 4-byte big-endian length prefix followed by a
UTF-8-encoded JSON payload.  This handles payloads of any size safely,
unlike newline-delimited protocols that break when JSON strings contain
embedded newlines.

    [ 4 bytes: uint32 payload-length ] [ N bytes: JSON payload ]

Large integers (RSA modulus n, tokens, signatures) are stored in the JSON
as plain Python int literals.  Python's json module preserves arbitrary-
precision integers without truncation.
"""

import json
import socket

# =============================================================================
# Addresses
# =============================================================================

EA_HOST = "127.0.0.1"
EA_PORT = 59000      # Election Authority  –  blind-signing service

VS_HOST = "127.0.0.1"
VS_PORT = 59001      # Voting Server       –  vote submission service

# =============================================================================
# Persistent file paths
# =============================================================================

# RSA private key  (n, e, d)  –  held by the EA only; never shared
EA_PRIVATE_KEY_FILE = "ea_keys_private.json"

# RSA public key   (n, e)     –  published openly; read by VS and voters
EA_PUBLIC_KEY_FILE  = "ea_keys_public.json"

# Voter roll: who is registered and whether they have received a signed token
VOTERS_REGISTRY_FILE = "voters_registry.json"

# Accepted votes and running tally (owned by the Voting Server)
VOTE_LEDGER_FILE = "vote_ledger.json"

# =============================================================================
# Election configuration
# =============================================================================

# Valid vote choices for this election
CANDIDATES = ["Candidate A", "Candidate B", "Candidate C"]

# Pre-registered voters  (voter_id → display info)
# In a real system these would be loaded from an official electoral roll.
DEFAULT_VOTERS = {
    "voter_001": {"name": "Alice",   "has_signed": False},
    "voter_002": {"name": "Bob",     "has_signed": False},
    "voter_003": {"name": "Charlie", "has_signed": False},
}

# =============================================================================
# Length-prefixed socket I/O
# =============================================================================

def send_msg(sock: socket.socket, data: dict) -> None:
    """
    Serialise `data` to JSON and send it over `sock` with a 4-byte
    big-endian length prefix.

    Large integers (e.g. n, blind signatures) are sent as JSON numbers;
    Python's json module handles arbitrary-precision ints transparently.
    """
    payload = json.dumps(data).encode("utf-8")
    header  = len(payload).to_bytes(4, "big")
    sock.sendall(header + payload)


def recv_msg(sock: socket.socket) -> dict:
    """
    Receive a length-prefixed JSON message from `sock` and return the
    parsed dict.  Blocks until the full message has arrived.
    """
    header  = _recv_exactly(sock, 4)
    length  = int.from_bytes(header, "big")
    payload = _recv_exactly(sock, length)
    return json.loads(payload.decode("utf-8"))


def _recv_exactly(sock: socket.socket, n: int) -> bytes:
    """
    Read exactly `n` bytes from `sock`, handling multiple partial recv()
    calls (TCP is a stream protocol and may fragment data).
    """
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(
                f"Connection closed after {len(buf)}/{n} bytes."
            )
        buf += chunk
    return buf
