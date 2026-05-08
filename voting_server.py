"""
voting_server.py: The Voting Server (VS).

Role in the Blind-RSA voting protocol
--------------------------------------
The Voting Server:
    1. Holds ONLY the public key (n, e) obtained from the EA's published
       bulletin board.  It does NOT have the private key d.
    2. Accepts vote submissions of the form  (choice, token m, signature s).
    3. Verifies the EA's signature:   sᵉ ≡ m  (mod n)
    4. Enforces double-vote prevention: each token m can be used only once.
    5. Records accepted votes anonymously and maintains a running tally.

Privacy guarantee
-----------------
The Voting Server cannot link a vote to a specific voter because:
    • It never saw the voter's identity during signing (blind protocol).
    • The token m is a random number chosen by the voter; without knowing
      the blinding factor r, the EA cannot map m ↔ voter either.
This is the "unlinkability" property central to Chaum's digital cash / voting
schemes.

Usage
-----
    python voting_server.py [--tally]

    --tally   Print the current vote tally and exit (no server started).
"""

import json
import os
import socket
import argparse

from common import (
    VS_HOST, VS_PORT,
    EA_PUBLIC_KEY_FILE, VOTE_LEDGER_FILE, CANDIDATES,
    send_msg, recv_msg,
)


# =============================================================================
# Public-key loading
# =============================================================================

def load_public_key():
    """
    Read the EA's public key (n, e) from the shared public-key file.

    The Voting Server only needs (n, e) to verify signatures; it never
    receives or stores the private exponent d.
    """
    if not os.path.exists(EA_PUBLIC_KEY_FILE):
        raise FileNotFoundError(
            f"'{EA_PUBLIC_KEY_FILE}' not found. "
            "Start the Election Authority first (python election_authority.py)."
        )
    with open(EA_PUBLIC_KEY_FILE) as f:
        data = json.load(f)
    n, e = data["n"], data["e"]
    print(
        f"[VS] Loaded EA public key: n has {len(str(n))} decimal digits, "
        f"e = {e}."
    )
    return n, e


# =============================================================================
# Vote ledger  (persistent storage of accepted tokens + tally)
# =============================================================================

def load_ledger() -> dict:
    """
    Load the vote ledger from disk, or create a fresh one.

    Structure:
        {
            "used_tokens": [<int>, <int>, …],   # tokens already cast
            "tally":       {"Candidate A": 0, …}
        }
    """
    if os.path.exists(VOTE_LEDGER_FILE):
        with open(VOTE_LEDGER_FILE) as f:
            return json.load(f)
    ledger = {
        "used_tokens": [],
        "tally": {c: 0 for c in CANDIDATES},
    }
    _save_ledger(ledger)
    return ledger


def _save_ledger(ledger: dict) -> None:
    with open(VOTE_LEDGER_FILE, "w") as f:
        json.dump(ledger, f, indent=2)


# =============================================================================
# Vote handler  –  one call per incoming connection
# =============================================================================

def handle_voter(conn: socket.socket, addr, n: int, e: int,
                 ledger: dict) -> None:
    """
    Handle one vote submission.

    Expected request JSON
    ----------------------
    {
        "vote":      "Candidate A",
        "token":     <int>,          # m  – voter's unblinded random token
        "signature": <int>           # s  – unblinded RSA signature  mᵈ mod n
    }

    Verification steps
    ------------------
    1. choice  ∈ CANDIDATES
    2. sᵉ mod n  ==  m            (valid EA signature)
    3. m not in used_tokens        (no double voting)

    If all checks pass, the vote is recorded anonymously.
    """
    print(f"\n[VS] Vote submission from {addr}")
    try:
        request = recv_msg(conn)

        choice    = request.get("vote")
        token     = request.get("token")
        signature = request.get("signature")

        # ── Step 1: validate vote choice ────────────────────────────────────
        if choice not in CANDIDATES:
            _reject(conn,
                    f"'{choice}' is not a valid candidate. "
                    f"Choose from {CANDIDATES}.")
            return

        if not isinstance(token, int) or not isinstance(signature, int):
            _reject(conn, "Missing or non-integer 'token' / 'signature'.")
            return

        # ── Step 2: verify the RSA signature  sᵉ mod n  ==  m ──────────────
        #
        # If s = mᵈ mod n  is a valid EA signature then:
        #     sᵉ = (mᵈ)ᵉ = m^{de} = m^{1 + k·φ(n)} = m · (m^{φ(n)})^k ≡ m
        # by Euler's theorem (since gcd(m, n) = 1 and φ(n) = (p-1)(q-1)).
        #
        recovered = pow(signature, e, n)   # sᵉ mod n
        if recovered != token:
            _reject(conn,
                    "Signature verification FAILED. "
                    "The token may be forged or corrupted.")
            return

        # ── Step 3: double-vote check ────────────────────────────────────────
        if token in ledger["used_tokens"]:
            _reject(conn,
                    "Token already used. Double-voting attempt detected.")
            return

        # ── Accept the vote ─────────────────────────────────────────────────
        ledger["used_tokens"].append(token)
        ledger["tally"][choice] = ledger["tally"].get(choice, 0) + 1
        _save_ledger(ledger)

        print(f"[VS] ACCEPTED vote for '{choice}'.")
        print(f"[VS] Current tally: {ledger['tally']}")

        send_msg(conn, {
            "status": "accepted",
            "message": f"Your vote for '{choice}' has been recorded anonymously.",
        })

    except Exception as exc:
        print(f"[VS] Error handling {addr}: {exc}")
        try:
            _reject(conn, f"Server error: {exc}")
        except Exception:
            pass
    finally:
        conn.close()


def _reject(conn: socket.socket, reason: str) -> None:
    print(f"[VS] REJECTED: {reason}")
    send_msg(conn, {"error": reason})


# =============================================================================
# Server entry point
# =============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Voting Server – anonymous vote submission service")
    parser.add_argument(
        "--tally", action="store_true",
        help="Print the current vote tally and exit.")
    args = parser.parse_args()

    if args.tally:
        ledger = load_ledger()
        total  = sum(ledger["tally"].values())
        print("\n── Current vote tally ──────────────────────────")
        for cand, count in ledger["tally"].items():
            bar = "█" * count
            print(f"  {cand:<15} {count:>3}  {bar}")
        print(f"  {'TOTAL':<15} {total:>3}")
        print("────────────────────────────────────────────────\n")
        return

    n, e   = load_public_key()
    ledger = load_ledger()

    print(f"\n[VS] Valid candidates: {CANDIDATES}")
    print(f"[VS] Current tally:    {ledger['tally']}")

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((VS_HOST, VS_PORT))
    server.listen(5)

    print(f"\n[VS] Listening on {VS_HOST}:{VS_PORT}  (Ctrl-C to stop)\n")

    try:
        while True:
            conn, addr = server.accept()
            handle_voter(conn, addr, n, e, ledger)
    except KeyboardInterrupt:
        print("\n[VS] Shutting down.")
        print(f"[VS] Final tally: {ledger['tally']}")
    finally:
        server.close()


if __name__ == "__main__":
    main()
