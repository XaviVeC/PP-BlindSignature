# Blind RSA Digital Voting System

A practical prototype of **Blind RSA Signatures** (Chaum, 1982) applied to a **digital election**, implemented in pure Python with socket communication and arbitrary-precision integers.

---

## Background

### Blind RSA Signatures (Chaum et al., CRYPTO'86)

A voter wants to obtain an authority's signature on a secret credential **without the authority learning what it signed**. The technique works as follows:

```
Public key  (n, e):   n = p·q,  e = 65537
Private key  d:       d ≡ e⁻¹  (mod φ(n))
```

| Step | Party | Operation |
|------|-------|-----------|
| 1 | Voter | Pick random token $m \in \mathbb{Z}_n^*$ and blinding factor $r$ with $\gcd(r,n)=1$ |
| 2 | Voter | Compute blinded token $m' = m \cdot r^e \bmod n$ |
| 3 | → EA | Send `voter_id` + $m'$ |
| 4 | EA | Compute blind signature $s' = (m')^d \bmod n = m^d \cdot r \bmod n$ |
| 5 | ← EA | Return $s'$ |
| 6 | Voter | Unblind: $s = s' \cdot r^{-1} \bmod n = m^d \bmod n$ |
| 7 | Voter | Verify locally: $s^e \bmod n \stackrel{?}{=} m$ |
| 8 | → VS | Send `(choice, m, s)` anonymously |
| 9 | VS | Verify $s^e \bmod n = m$ and that $m$ is unused |

**Why is the math correct?**  
$s' = (m \cdot r^e)^d = m^d \cdot r^{ed}$.  
By Euler's theorem $r^{\varphi(n)} \equiv 1 \pmod{n}$, and since $ed \equiv 1 \pmod{\varphi(n)}$, we get $r^{ed} \equiv r \pmod{n}$.  
So $s' = m^d \cdot r$, and dividing by $r$ gives the valid signature $s = m^d$.

### Application to Elections

| Property | How it is achieved |
|----------|-------------------|
| **Anonymity** | EA signs the blinded token; it never sees $m$. VS sees $m$ but never sees `voter_id`. |
| **Integrity** | VS verifies the EA's RSA signature before accepting any vote. |
| **One vote per voter** | EA enforces one blind signature per `voter_id`. VS rejects duplicate tokens $m$. |
| **Verifiability** | The voter locally verifies $s^e \bmod n = m$ before submitting. |

---

## File Structure

```
repo/
├── crypto_utils.py          # Miller-Rabin, prime generation, mod inverse, RSA keygen
├── common.py                # Shared constants, socket send/recv helpers
├── election_authority.py    # EA server  (port 59000) – blind signing
├── voting_server.py         # VS server  (port 59001) – vote submission
├── voter.py                 # Voter client
└── README.md
```

Files created at runtime:

```
ea_keys_private.json    # RSA (n, e, d)  – EA only
ea_keys_public.json     # RSA (n, e)     – published to VS and voters
voters_registry.json    # Registered voters + signing status
vote_ledger.json        # Used tokens + vote tally
```

---

## Requirements

- **Python 3.8+** (no third-party libraries; uses only the standard library)
- Three separate terminals (or processes) to run the EA server, VS server, and voters

---

## Quick Start

### 1. Start the Election Authority

```powershell
# Terminal 1
python election_authority.py
```

On first run this generates a fresh RSA key pair and saves `ea_keys_public.json`.  
Use `--bits 256` for faster (but weaker) keys during testing:

```powershell
python election_authority.py --bits 256
```

Expected output (first run):
```
  [keygen] Generating 512-bit prime p …
  [keygen] Generating 512-bit prime q …
  [keygen] n = p·q has 1024 bits (309 decimal digits).
[EA] Public key  saved to 'ea_keys_public.json'.

[EA] ── Public key (published on bulletin board) ──
[EA]   n = 12345…  (309 digits)
[EA]   e = 65537

[EA] Listening on 127.0.0.1:9000  (Ctrl-C to stop)
```

### 2. Start the Voting Server

```powershell
# Terminal 2
python voting_server.py
```

### 3. Cast votes

```powershell
# Terminal 3 – Alice votes
python voter.py voter_001 "Candidate A"

# Terminal 4 – Bob votes
python voter.py voter_002 "Candidate B"

# Terminal 5 – Charlie votes
python voter.py voter_003 "Candidate A"
```

### 4. View the tally

```powershell
python voting_server.py --tally
```

Output:
```
── Current vote tally ──────────────────────────
  Candidate A     2  ██
  Candidate B     1  █
  Candidate C     0
  TOTAL           3
────────────────────────────────────────────────
```

---

## Security Demos

### Double-voting attempt (same voter)

```powershell
python voter.py voter_001 "Candidate C"
```

The EA rejects the request because `voter_001` already received a signed token:
```
[EA] REJECTED: Voter 'voter_001' has already received a signed token (one token per voter).
```

### Forged signature (manual test)

Edit `voter.py` temporarily to submit `signature = 12345` instead of the real `s`.  
The VS will reject it:
```
[VS] REJECTED: Signature verification FAILED.
```

### Fresh election

```powershell
# Removes all state files and regenerates keys
python election_authority.py --reset
```

---

## Arbitrary-Precision Integers

Python's built-in `int` type handles arbitrarily large integers natively.  
With the default `--bits 512` setting:

- Each prime $p, q$ has **≈ 154 decimal digits** (512 bits)
- The modulus $n = p \cdot q$ has **≈ 309 decimal digits** (1024 bits)
- Tokens, blinded tokens, and signatures are all integers in $[0, n)$

All modular exponentiations (`pow(base, exp, mod)`) are performed by Python's built-in fast binary method, which handles 300-digit numbers efficiently.

---

## Architecture & Socket Protocol

```
                  ┌───────────────────┐
                  │ Election Authority│  port 59000
                  │  (n, e, d)        │  blind signing
                  └────────┬──────────┘
          voter_id + m'    │  s' (blind sig)
                  ┌────────┴──────────┐
                  │      Voter        │
                  └────────┬──────────┘
          choice + m + s   │  accepted / rejected
                  ┌────────┴──────────┐
                  │  Voting Server    │  port 59001
                  │  (n, e) only      │  verification & tally
                  └───────────────────┘
```

Messages are framed with a **4-byte big-endian length prefix** followed by a UTF-8 JSON payload, so large integers (300+ decimal digits) are transmitted safely without truncation.

---

## Key Design Decisions

| Decision | Rationale |
|----------|-----------|
| Pure stdlib (no `sympy`, no `cryptography`) | Demonstrates that the math works with Python's built-in `int` alone |
| Miller-Rabin with 20 rounds | Error probability < $10^{-12}$; faster than deterministic tests for large numbers |
| `e = 65537` | Standard choice; $\gcd(65537, \varphi(n)) = 1$ for virtually all prime pairs |
| JSON for key storage | Human-readable; Python's `json` module preserves arbitrary-precision `int` natively |
| `secrets.randbelow()` for all random choices | Cryptographically secure PRNG (OS entropy source) |
| Length-prefixed socket messages | Handles large payloads that TCP may split across multiple `recv()` calls |

---

## References

1. D. Chaum, J.-H. Evertse, J. van de Graaf, R. Peralta.  
   *"Demonstrating Possession of a Discrete Logarithm Without Revealing It."*  
   CRYPTO'86, LNCS 263, pp. 200–212, Springer, 1987.

2. D. Chaum.  
   *"Blind Signatures for Untraceable Payments."*  
   CRYPTO'82, Plenum Press, pp. 199–203, 1983.

3. R. Rivest, A. Shamir, L. Adleman.  
   *"A method for obtaining digital signatures and public-key cryptosystems."*  
   CACM 21(2), pp. 120–126, 1978.

4. M. Rabin.  
   *"Probabilistic algorithm for testing primality."*  
   Journal of Number Theory 12(1), pp. 128–138, 1980.
