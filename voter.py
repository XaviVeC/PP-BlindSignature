"""
voter.py: The Voter client.

Full Blind-RSA voting protocol (Chaum et al., CRYPTO'86)
---------------------------------------------------------
    Public parameters shared by all parties:
        n, e  ← EA's RSA public key  (loaded from ea_keys_public.json)

    PHASE 1 – Token generation
        voter generates a random token  m ∈ [2, n-1]  with gcd(m, n) = 1.
        This token is a secret credential that will authorise exactly one vote.

    PHASE 2 – Blind signing  (voter ↔ Election Authority, port 59000)
        a) Choose random blinding factor  r ∈ [2, n-1]  with gcd(r, n) = 1.
        b) Blind the token:              m' = m · rᵉ  mod n
        c) Send  (voter_id, m')  to the EA.  The EA sees m', NOT m.
        d) EA returns:                   s' = (m')ᵈ mod n
                                            = mᵈ · r  mod n
        e) Unblind:                      s  = s' · r⁻¹ mod n
                                            = mᵈ     mod n
        f) Verify locally:               sᵉ mod n  ==  m  ✓

    PHASE 3 – Anonymous vote submission  (voter ↔ Voting Server, port 59001)
        Send  (choice, m, s)  to the VS anonymously.
        The VS checks sᵉ ≡ m (valid EA signature) and that m is fresh.
        The vote is recorded; no link back to voter_id is possible because:
            • The EA never knew m (only m').
            • The VS never sees voter_id.

Privacy analysis
----------------
    • Unlinkability:  The EA cannot correlate m' (what it signed) with m
      (what the VS receives) without knowing r.  The VS cannot identify
      the voter because it only receives the anonymous tuple (choice, m, s).
    • One-vote-per-voter:  The EA enforces "one signature per voter_id";
      the VS enforces "one vote per token m" (double-vote detection).

Usage
-----
    python voter.py <voter_id> <candidate>

    voter_id  : voter_001 | voter_002 | voter_003
    candidate : "Candidate A" | "Candidate B" | "Candidate C"

Example
-------
    python voter.py voter_001 "Candidate A"
    python voter.py voter_002 "Candidate B"
    python voter.py voter_001 "Candidate C"   # ← EA rejects (already signed)
"""

import json
import os
import secrets
import socket
import sys
import math

from crypto_utils import mod_inverse
from common import (
    EA_HOST, EA_PORT,
    VS_HOST, VS_PORT,
    EA_PUBLIC_KEY_FILE, VOTERS_REGISTRY_FILE, CANDIDATES,
    send_msg, recv_msg,
)


# =============================================================================
# Public-key loading
# =============================================================================

def load_public_key():
    """
    Load the EA's public key (n, e) from the shared file.
    The voter only needs the public key; the private exponent d is never used
    on the voter's side.
    """
    if not os.path.exists(EA_PUBLIC_KEY_FILE):
        raise FileNotFoundError(
            f"'{EA_PUBLIC_KEY_FILE}' not found. "
            "Ensure the Election Authority has been started at least once."
        )
    with open(EA_PUBLIC_KEY_FILE) as f:
        data = json.load(f)
    return data["n"], data["e"]


# =============================================================================
# Blind RSA – Voter-side operations
# =============================================================================

def blind_token(m: int, n: int, e: int):
    """
    Blind the token m using the EA's public key (n, e).

    Chooses a random blinding factor r with gcd(r, n) = 1  and computes:
        m' = m · rᵉ  mod n

    Returns (m', r).  The caller must keep r secret until after unblinding.

    Why rᵉ?  When the EA computes (m')ᵈ, the rᵉ factor becomes r^(ed) = r
    (by Euler's theorem), which the voter can then divide out with r⁻¹.
    """
    # r must be coprime with n = p·q.  For large n, a random r ∈ [2, n-1] is
    # coprime with overwhelming probability  (prob of failure ≈ 1/p + 1/q).
    while True:
        r = 2 + secrets.randbelow(n - 2)   # uniform in [2, n-1]
        if math.gcd(r, n) == 1:
            break

    blinded = (m * pow(r, e, n)) % n       # m' = m · rᵉ mod n
    return blinded, r


def unblind_signature(s_prime: int, r: int, n: int) -> int:
    """
    Remove the blinding factor to recover the actual RSA signature.

    Unblinding:
        s = s' · r⁻¹  mod n
          = (mᵈ · r) · r⁻¹  mod n
          = mᵈ  mod n

    This is the valid RSA signature on m that the EA would have produced
    if it had signed m directly — without ever learning m.
    """
    r_inv = mod_inverse(r, n)              # r⁻¹ mod n  (extended Euclidean)
    return (s_prime * r_inv) % n


def verify_signature(m: int, s: int, n: int, e: int) -> bool:
    """
    Verify that s is a valid RSA signature on m under public key (n, e).

    Checks  sᵉ mod n  ==  m.
    This is exactly what the Voting Server will check, so calling it locally
    lets the voter detect EA misbehaviour before submitting the vote.
    """
    return pow(s, e, n) == m


# =============================================================================
# Phase 2 – Blind signing (voter ↔ EA)
# =============================================================================

def obtain_blind_signature(voter_id: str, m: int, n: int, e: int) -> int:
    """
    Full blind-signing exchange with the Election Authority.

    Steps
    -----
    1. Blind m to get  (m', r).
    2. Send  { voter_id, m' }  to the EA.
    3. Receive  s' = (m')ᵈ mod n  from the EA.
    4. Unblind:  s = s' · r⁻¹ mod n  =  mᵈ mod n.
    5. Verify:   sᵉ mod n  ==  m.

    Returns
    -------
    s : int  –  the valid EA signature on m  (mᵈ mod n)
    """
    print(f"\n[Voter {voter_id}] ── Phase 2: Blind Signing ──")

    # ── Step 1: Blind the token ──────────────────────────────────────────────
    m_prime, r = blind_token(m, n, e)

    _show("Token m (secret, first 30 hex chars)",        hex(m)[:32])
    _show("Blinding factor r (secret, first 30 hex)",    hex(r)[:32])
    _show("Blinded token m' sent to EA (first 30 hex)",  hex(m_prime)[:32])
    print(f"[Voter {voter_id}] (EA will sign m', not m → anonymity preserved)")

    # ── Steps 2-3: Communicate with the EA ──────────────────────────────────
    print(f"[Voter {voter_id}] Connecting to EA at {EA_HOST}:{EA_PORT} …")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.connect((EA_HOST, EA_PORT))
        send_msg(sock, {"voter_id": voter_id, "blinded_token": m_prime})
        response = recv_msg(sock)

    if "error" in response:
        print(f"[Voter {voter_id}] EA rejected request: {response['error']}")
        sys.exit(1)

    s_prime = response["blind_signature"]
    _show("Blind signature s' received from EA (first 30 hex)", hex(s_prime)[:32])

    # ── Step 4: Unblind ──────────────────────────────────────────────────────
    s = unblind_signature(s_prime, r, n)
    _show("Unblinded signature s = s'·r⁻¹ mod n (first 30 hex)", hex(s)[:32])

    # ── Step 5: Local verification ───────────────────────────────────────────
    if not verify_signature(m, s, n, e):
        raise RuntimeError(
            "Local signature verification FAILED!  "
            "The EA may have returned a wrong value."
        )
    print(f"[Voter {voter_id}] Local check:  sᵉ mod n == m  ✓")

    return s


# =============================================================================
# Phase 3 – Anonymous vote submission (voter ↔ VS)
# =============================================================================

def submit_vote(voter_id: str, choice: str, m: int, s: int) -> None:
    """
    Submit the anonymous vote to the Voting Server.

    The VS receives  (choice, m, s)  but has no way to learn voter_id
    because the EA's blind-signing ensures m and the voter's identity are
    unlinkable.
    """
    print(f"\n[Voter {voter_id}] ── Phase 3: Vote Submission ──")
    print(f"[Voter {voter_id}] Choice: '{choice}'")
    print(f"[Voter {voter_id}] (VS cannot link this submission to voter_id)")

    print(f"[Voter {voter_id}] Connecting to VS at {VS_HOST}:{VS_PORT} …")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.connect((VS_HOST, VS_PORT))
        send_msg(sock, {"vote": choice, "token": m, "signature": s})
        response = recv_msg(sock)

    if "error" in response:
        print(f"[Voter {voter_id}] REJECTED by VS: {response['error']}")
        sys.exit(1)
    else:
        print(f"[Voter {voter_id}] ACCEPTED: {response['message']}")


# =============================================================================
# Helpers
# =============================================================================

def _show(label: str, value: str) -> None:
    print(f"  {label}:  {value}…")


# =============================================================================
# Main
# =============================================================================

def main():
    if len(sys.argv) < 3:
        print(__doc__)
        print("Usage: python voter.py <voter_id> <candidate>")
        print(f"       Candidates: {CANDIDATES}")
        sys.exit(1)

    voter_id = sys.argv[1]
    choice   = sys.argv[2]

    if choice not in CANDIDATES:
        print(f"Error: '{choice}' is not a valid candidate.")
        print(f"       Choose from: {CANDIDATES}")
        sys.exit(1)

    print(f"\n{'═' * 60}")
    print(f"  BLIND-RSA DIGITAL VOTING  –  voter: {voter_id}")
    print(f"{'═' * 60}")

    # ── Load public key ──────────────────────────────────────────────────────
    n, e = load_public_key()
    print(f"\n[Voter {voter_id}] EA public key loaded.")
    print(f"[Voter {voter_id}] n has {len(str(n))} decimal digits "
          f"({n.bit_length()} bits).")

    # ── Pre-check: has this voter already obtained a signed token? ────────────
    # Read the local registry before doing any crypto work so we fail fast
    # without wasting time on prime arithmetic or a network round-trip.
    if os.path.exists(VOTERS_REGISTRY_FILE):
        with open(VOTERS_REGISTRY_FILE) as _f:
            _registry = json.load(_f)
        if voter_id not in _registry:
            print(f"[Voter {voter_id}] Not found in the voter registry. Aborting.")
            sys.exit(1)
        if _registry[voter_id].get("has_signed"):
            print(f"[Voter {voter_id}] This voter has already received a signed "
                  f"token and cannot vote again.")
            sys.exit(1)

    # ── Phase 1: Generate random voting token ────────────────────────────────
    #
    # m is a uniformly random element of  Zₙ* = {x : gcd(x,n)=1, 1 < x < n}.
    # It represents a one-time anonymous credential for this vote.
    #
    print(f"\n[Voter {voter_id}] ── Phase 1: Token Generation ──")
    m = 2 + secrets.randbelow(n - 2)       # random in [2, n-1]
    while math.gcd(m, n) != 1:
        m = 2 + secrets.randbelow(n - 2)
    print(f"[Voter {voter_id}] Random token m generated "
          f"({len(str(m))} decimal digits).")

    # ── Phase 2: Obtain blind signature from EA ──────────────────────────────
    s = obtain_blind_signature(voter_id, m, n, e)

    # ── Phase 3: Submit anonymous vote to Voting Server ──────────────────────
    submit_vote(voter_id, choice, m, s)

    print(f"\n{'═' * 60}")
    print(f"  VOTING COMPLETE")
    print(f"{'═' * 60}\n")


if __name__ == "__main__":
    main()
