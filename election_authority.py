"""
election_authority.py: The Election Authority (EA) server.

Role in the Blind-RSA voting protocol
--------------------------------------
The EA is a trusted third party that:
    1. Generates the RSA key pair (n, e, d) once before the election.
    2. Publishes the public key (n, e) so that the Voting Server and
       every voter can verify signatures.
    3. During the registration phase, accepts BLINDED tokens from
       registered voters and returns a BLIND SIGNATURE.
       Crucially, the EA never sees the unblinded token, so it cannot
       link a particular signed credential to the voter who requested it.
    4. Enforces the "one signature per voter" rule to prevent multiple
       registrations from the same identity.

Privacy guarantee
-----------------
Because the EA signs the blinded token  m' = m · rᵉ mod n  (not m itself),
it learns nothing about m.  When the voter removes the blinding factor,
the resulting valid signature  s = mᵈ mod n  is unlinkable to this
interaction.  See Chaum et al., CRYPTO'86, for the formal proof.

Usage
-----
    python election_authority.py [--reset] [--bits BITS]

    --reset   Delete existing key files and voter registry (fresh election).
    --bits N  Bit length of each RSA prime  (default 512; use 256 for speed).
"""

import json
import os
import socket
import argparse

from crypto_utils import generate_rsa_keypair
from common import (
    EA_HOST, EA_PORT,
    EA_PRIVATE_KEY_FILE, EA_PUBLIC_KEY_FILE,
    VOTERS_REGISTRY_FILE, DEFAULT_VOTERS,
    send_msg, recv_msg,
)


# =============================================================================
# Key management
# =============================================================================

def load_or_generate_keys(prime_bits: int = 512):
    """
    Load RSA keys from disk if they exist, otherwise generate a fresh pair.

    Two JSON files are produced:
        ea_keys_private.json  –  {n, e, d}  kept secret by the EA
        ea_keys_public.json   –  {n, e}     published on the bulletin board

    Storing large integers as JSON numbers works correctly in Python because
    json.dumps / json.loads preserve arbitrary-precision ints natively.
    """
    if os.path.exists(EA_PRIVATE_KEY_FILE):
        with open(EA_PRIVATE_KEY_FILE) as f:
            data = json.load(f)
        n, e, d = data["n"], data["e"], data["d"]
        print(
            f"[EA] Loaded existing keys from '{EA_PRIVATE_KEY_FILE}'. "
            f"n has {len(str(n))} decimal digits."
        )
    else:
        print(f"[EA] Generating new RSA key pair (prime_bits={prime_bits}) …")
        n, e, d = generate_rsa_keypair(prime_bits)

        # Save private key (EA only)
        with open(EA_PRIVATE_KEY_FILE, "w") as f:
            json.dump({"n": n, "e": e, "d": d}, f, indent=2)
        print(f"[EA] Private key saved to '{EA_PRIVATE_KEY_FILE}'.")

        # Save public key (shared openly)
        with open(EA_PUBLIC_KEY_FILE, "w") as f:
            json.dump({"n": n, "e": e}, f, indent=2)
        print(f"[EA] Public key  saved to '{EA_PUBLIC_KEY_FILE}'.")

    return n, e, d


# =============================================================================
# Voter registry
# =============================================================================

def load_voter_registry():
    """
    Load the voter registry from disk, or initialise it with DEFAULT_VOTERS.

    Each entry:  voter_id → { "name": str, "has_signed": bool }
    'has_signed' becomes True once the EA issues a blind signature to that voter.
    """
    if os.path.exists(VOTERS_REGISTRY_FILE):
        with open(VOTERS_REGISTRY_FILE) as f:
            return json.load(f)

    # First run: create the default registry
    with open(VOTERS_REGISTRY_FILE, "w") as f:
        json.dump(DEFAULT_VOTERS, f, indent=2)
    print(f"[EA] Created voter registry ('{VOTERS_REGISTRY_FILE}') "
          f"with {len(DEFAULT_VOTERS)} registered voters.")
    return dict(DEFAULT_VOTERS)   # return a mutable copy


def save_voter_registry(registry: dict) -> None:
    with open(VOTERS_REGISTRY_FILE, "w") as f:
        json.dump(registry, f, indent=2)


# =============================================================================
# Request handler  –  one call per incoming connection
# =============================================================================

def handle_client(conn: socket.socket, addr, n: int, e: int, d: int,
                  registry: dict) -> None:
    """
    Handle one blind-signing request from a voter.

    Expected request JSON
    ----------------------
    {
        "voter_id":      "voter_001",
        "blinded_token": <int>          # m' = m · rᵉ mod n
    }

    Response JSON  (success)
    ------------------------
    {
        "blind_signature": <int>        # s' = (m')ᵈ mod n
    }

    Response JSON  (error)
    ----------------------
    {
        "error": "<reason>"
    }

    Blind RSA signing step (EA side)
    ---------------------------------
        s' = (m')ᵈ mod n
           = (m · rᵉ)ᵈ mod n
           = mᵈ · r^(ed) mod n
           = mᵈ · r mod n        [because r^{φ(n)} ≡ 1 (mod n), so r^{ed}≡r]

    The EA only ever sees m' (the blinded value), never m itself.
    """
    print(f"\n[EA] Connection from {addr}")
    try:
        request = recv_msg(conn)

        voter_id      = request.get("voter_id", "")
        blinded_token = request.get("blinded_token")

        # ── Eligibility checks ──────────────────────────────────────────────
        if voter_id not in registry:
            _reject(conn, f"Voter '{voter_id}' is not on the electoral roll.")
            return

        if registry[voter_id]["has_signed"]:
            _reject(conn,
                    f"Voter '{voter_id}' has already received a signed token "
                    f"(one token per voter).")
            return

        if blinded_token is None or not isinstance(blinded_token, int):
            _reject(conn, "Missing or invalid 'blinded_token' field.")
            return

        # ── Blind signing ────────────────────────────────────────────────────
        # s' = (m')ᵈ mod n
        # Python's built-in pow(base, exp, mod) uses the fast square-and-
        # multiply algorithm and works with arbitrary-precision integers.
        blind_signature = pow(blinded_token, d, n)

        name = registry[voter_id]["name"]
        print(f"[EA] Blindly signed token for voter '{voter_id}' ({name}).")
        print(f"[EA] (The EA sees only the blinded value, NOT the actual token.)")

        # ── Mark voter as signed ─────────────────────────────────────────────
        registry[voter_id]["has_signed"] = True
        save_voter_registry(registry)

        send_msg(conn, {"blind_signature": blind_signature})

    except Exception as exc:
        print(f"[EA] Error handling {addr}: {exc}")
        try:
            _reject(conn, f"Server error: {exc}")
        except Exception:
            pass
    finally:
        conn.close()


def _reject(conn: socket.socket, reason: str) -> None:
    """Send an error response and log it."""
    print(f"[EA] REJECTED: {reason}")
    send_msg(conn, {"error": reason})


# =============================================================================
# Server entry point
# =============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Election Authority – Blind RSA signing service")
    parser.add_argument(
        "--reset", action="store_true",
        help="Delete existing keys and registry to start a fresh election.")
    parser.add_argument(
        "--bits", type=int, default=512,
        help="RSA prime bit length (default 512 ≈ 309-digit modulus; "
             "use 256 for faster demo key generation).")
    args = parser.parse_args()

    # Optional reset  (removes state files)
    if args.reset:
        for path in (EA_PRIVATE_KEY_FILE, EA_PUBLIC_KEY_FILE,
                     VOTERS_REGISTRY_FILE):
            if os.path.exists(path):
                os.remove(path)
                print(f"[EA] Removed '{path}'.")

    n, e, d = load_or_generate_keys(args.bits)
    registry = load_voter_registry()

    print(f"\n[EA] ── Public key (published on bulletin board) ──")
    print(f"[EA]   n = {str(n)[:72]}… ({len(str(n))} digits)")
    print(f"[EA]   e = {e}")
    print(f"\n[EA] Registered voters: {list(registry.keys())}")

    # ── TCP server loop ──────────────────────────────────────────────────────
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((EA_HOST, EA_PORT))
    server.listen(5)

    print(f"\n[EA] Listening on {EA_HOST}:{EA_PORT}  (Ctrl-C to stop)\n")

    try:
        while True:
            conn, addr = server.accept()
            handle_client(conn, addr, n, e, d, registry)
    except KeyboardInterrupt:
        print("\n[EA] Shutting down.")
    finally:
        server.close()


if __name__ == "__main__":
    main()
