"""
crypto_utils.py: Cryptographic primitives for the Blind-RSA Voting System.

All arithmetic uses Python's built-in arbitrary-precision int, which handles
numbers with hundreds of decimal digits without any external library.

Key sizes in this prototype
    prime_bits = 512  →  n = p · q  ≈ 1 024 bits  ≈ 309 decimal digits

Blind RSA signing at a glance (Chaum 1982 / Chaum et al. CRYPTO'86)
    Public key : (n, e)       n = p·q,   e = 65537
    Private key: d            d ≡ e⁻¹  (mod φ(n))

    Voter (prover) wants a signature on token m WITHOUT the EA learning m:
        1. Choose random blinding factor r ∈ Zₙ*  (gcd(r,n)=1)
        2. Blinded message:      m'  = m · rᵉ  mod n
        3. Voter sends m' to EA.
        4. EA signs blindly:     s'  = (m')ᵈ  mod n
                                     = mᵈ · r^(ed)  mod n
                                     = mᵈ · r       mod n   (Euler: r^φ(n)≡1)
        5. Voter unblinds:       s   = s' · r⁻¹  mod n
                                     = mᵈ  mod n    ← valid RSA signature!
        6. Anyone can verify:    sᵉ  ≡ m  (mod n)

References
    • D. Chaum, J.-H. Evertse, J. van de Graaf, R. Peralta,
      "Demonstrating Possession of a Discrete Logarithm Without Revealing It,"
      CRYPTO'86, LNCS 263, pp. 200–212, 1987.
    • R. Rivest, A. Shamir, L. Adleman,
      "A method for obtaining digital signatures and public-key cryptosystems,"
      CACM 21(2), pp. 120–126, 1978.
"""

import math
import secrets


# =============================================================================
# 1. PRIMALITY TESTING  (Miller-Rabin, 1975)
# =============================================================================

def miller_rabin(n: int, rounds: int = 20) -> bool:
    """
    Probabilistic primality test.

    A composite n passes all 'rounds' rounds with probability ≤ 4^{-rounds}.
    With rounds = 20 the false-positive probability is < 10^{-12}.

    Algorithm
    ---------
    Factor n-1 = 2^r · d  (d odd, r ≥ 1).
    For each random witness  a ∈ [2, n-2]:
        x = a^d mod n
        If x ∈ {1, n-1}  →  this witness passes (probably prime)
        Otherwise square up to r-1 times:
            if x ever reaches n-1  →  this witness passes
            if not               →  n is DEFINITELY COMPOSITE
    """
    if n < 2:
        return False

    # Fast rejection: trial division against the first small primes
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]
    if n in small:
        return True
    if any(n % p == 0 for p in small):
        return False

    # Write n-1 = 2^r · d  (d odd)
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)   # uniform random in [2, n-2]
        x = pow(a, d, n)                   # Python uses fast binary modular exp

        if x == 1 or x == n - 1:
            continue  # This witness gives no information (probably prime)

        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break  # Witness passed; move to next one
        else:
            return False  # Witness found n to be composite

    return True  # All witnesses passed → probably prime


def generate_prime(bits: int) -> int:
    """
    Generate a random prime of exactly `bits` bits.

    Repeatedly samples a random odd `bits`-bit integer and runs Miller-Rabin.
    By the Prime Number Theorem, expected iterations ≈ 0.7 · bits.
    """
    while True:
        # MSB = 1 ensures exact bit-length; LSB = 1 ensures odd
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if miller_rabin(candidate):
            return candidate


# =============================================================================
# 2. MODULAR ARITHMETIC
# =============================================================================

def extended_gcd(a: int, b: int):
    """
    Extended Euclidean algorithm.

    Returns (g, x, y)  such that  a·x + b·y = g = gcd(a, b).
    Used by mod_inverse to find e⁻¹ mod φ(n).
    """
    if a == 0:
        return b, 0, 1
    g, x, y = extended_gcd(b % a, a)
    return g, y - (b // a) * x, x


def mod_inverse(a: int, m: int) -> int:
    """
    Compute the modular multiplicative inverse  a⁻¹ mod m.

    Returns x such that  a · x ≡ 1 (mod m).
    Raises ValueError if gcd(a, m) ≠ 1 (inverse does not exist).

    Used for:
        - Computing the RSA private exponent:  d = e⁻¹ mod φ(n)
        - Unblinding the signature:            s = s' · r⁻¹ mod n
    """
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError(
            f"Modular inverse does not exist: gcd({a % m}, {m}) = {g}."
        )
    return x % m


# =============================================================================
# 3. RSA KEY GENERATION
# =============================================================================

def generate_rsa_keypair(prime_bits: int = 512):
    """
    Generate an RSA key pair  (n, e, d).

    Parameters
    ----------
    prime_bits : int
        Bit length of each prime factor p and q (default 512).
        Resulting n = p·q ≈ 2·prime_bits bits:
            prime_bits = 256  →  n ≈  512 bits ≈  155 decimal digits
            prime_bits = 512  →  n ≈ 1024 bits ≈  309 decimal digits  ← default
            prime_bits = 664  →  n ≈ 1328 bits ≈  400 decimal digits
        For production, use prime_bits ≥ 2048.

    Returns
    -------
    n : int   Public modulus        n = p · q
    e : int   Public exponent       e = 65537  (Fermat prime F₄ = 2^16 + 1)
    d : int   Private exponent      d ≡ e⁻¹  (mod φ(n))

    Key relationships
        φ(n)  = (p-1)(q-1)        Euler's totient of n
        e · d ≡ 1  (mod φ(n))     RSA key equation
        m^{ed} ≡ m  (mod n)       Follows from Euler's theorem (gcd(m,n)=1)
    """
    print(f"  [keygen] Generating {prime_bits}-bit prime p …", flush=True)
    p = generate_prime(prime_bits)

    print(f"  [keygen] Generating {prime_bits}-bit prime q …", flush=True)
    q = generate_prime(prime_bits)
    while q == p:                              # Ensure p ≠ q
        q = generate_prime(prime_bits)

    n     = p * q
    phi_n = (p - 1) * (q - 1)                 # Euler's totient φ(n)

    # e = 65537 is coprime to φ(n) for virtually all safe prime pairs.
    e = 65537
    if math.gcd(e, phi_n) != 1:
        raise RuntimeError("gcd(e, φ(n)) ≠ 1 — unlucky prime pair; regenerate.")

    # Private exponent: solving  e · d ≡ 1 (mod φ(n))
    d = mod_inverse(e, phi_n)

    print(
        f"  [keygen] n = p·q has {n.bit_length()} bits "
        f"({len(str(n))} decimal digits).",
        flush=True,
    )
    return n, e, d
