"""
audit_scheme.py -- RSA-group homomorphic-tag PDP with PUBLIC verification.

Implements the protocol of Section 3.2 of the paper:

    KeyGen : N = p*q, public exponent e, private exponent d (e*d = 1 mod phi(N)),
             g = random quadratic residue in Z_N^*.  pk = (N, e, g), sk = d.
    TagGen : t_i = ( H(fid,i) * g^{m_i} )^d  mod N
    Challenge : Q = {(i, v_i)}, i in a random c-subset of {0..n-1}, v_i random 16-bit (default)
    Proof  : mu = sum v_i * m_i  (integer),  T = prod t_i^{v_i} mod N
    Verify : T^e == prod H(fid,i)^{v_i} * g^mu  (mod N)       [uses pk only]

Batch verification (shared key domain) is provided in two variants:
    verify_batch_naive    : plain product aggregation (NOT sound against
                            cancelling errors -- kept to reproduce the paper's
                            Experiment 3 and to demonstrate the attack)
    verify_batch_smallexp : small-exponent test of Bellare-Garay-Rabin (sound
                            except with probability ~2^-lambda)

IMPORTANT: all randomness here comes from explicitly seeded random.Random
instances so that every experiment is reproducible.  This is NOT suitable for
generating real keys.  Modular arithmetic is Python's built-in pow(a, b, n)
(CPython big-int arithmetic, no GMP, not constant-time).
"""
import hashlib
import math
import random
from collections import namedtuple

PublicKey = namedtuple("PublicKey", "N e g bits")

COEFF_BITS = 16          # bit length of challenge coefficients v_i
E_DEFAULT = 65537        # public exponent

_SMALL_PRIMES = [p for p in range(3, 2000) if all(p % q for q in range(2, int(p ** 0.5) + 1))]


# ------------------------------------------------------------------ keygen --
def _is_probable_prime(n, rng, rounds=24):
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits, rng, e=E_DEFAULT):
    """Random `bits`-bit prime p with gcd(e, p-1) = 1 (top two bits set)."""
    while True:
        cand = rng.getrandbits(bits) | (3 << (bits - 2)) | 1
        if math.gcd(e, cand - 1) == 1 and _is_probable_prime(cand, rng):
            return cand


def keygen(modulus_bits, rng, e=E_DEFAULT):
    """Return (pk, d).  modulus_bits = |N| (e.g. 1024 or 2048)."""
    half = modulus_bits // 2
    p = gen_prime(half, rng, e)
    q = gen_prime(half, rng, e)
    while q == p:
        q = gen_prime(half, rng, e)
    N = p * q
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    g = pow(rng.randrange(2, N - 1), 2, N)       # random element of QR_N
    return PublicKey(N, e, g, N.bit_length()), d  # p, q, phi discarded


# -------------------------------------------------------------------- hash --
def H(pk, fid, i):
    """Full-domain hash into Z_N: SHA-256 in counter mode, |N|+64 bits, reduced mod N."""
    nbytes = (pk.N.bit_length() + 64 + 7) // 8
    out, ctr = b"", 0
    while len(out) < nbytes:
        out += hashlib.sha256(f"{fid}|{i}|{ctr}".encode()).digest()
        ctr += 1
    return int.from_bytes(out[:nbytes], "big") % pk.N


# ----------------------------------------------------------------- tagging --
def gen_tag(pk, d, fid, i, m):
    return pow((H(pk, fid, i) * pow(pk.g, m, pk.N)) % pk.N, d, pk.N)


def gen_tags(pk, d, fid, blocks, indices=None):
    """Tags for all blocks (list) or, if `indices` is given, only those (dict)."""
    if indices is None:
        return [gen_tag(pk, d, fid, i, m) for i, m in enumerate(blocks)]
    return {i: gen_tag(pk, d, fid, i, blocks[i]) for i in indices}


# ------------------------------------------------------ challenge / proof ---
def challenge(n_blocks, c, rng, coeff_bits=COEFF_BITS):
    """Q = {i: v_i}: c distinct random indices (without replacement), random coefficients."""
    idx = rng.sample(range(n_blocks), min(c, n_blocks))
    return {i: rng.randrange(1, 2 ** coeff_bits) for i in idx}


def gen_proof(pk, blocks, tags, coeffs):
    """CSP side: uses only stored blocks/tags and the public modulus."""
    N = pk.N
    mu, T = 0, 1
    for i, v in coeffs.items():
        mu += v * blocks[i]
        T = (T * pow(tags[i], v, N)) % N
    return mu, T


def _rhs_hash_part(pk, fid, coeffs):
    N = pk.N
    r = 1
    for i, v in coeffs.items():
        r = (r * pow(H(pk, fid, i), v, N)) % N
    return r


def verify(pk, fid, coeffs, mu, T):
    """Public verification: T^e == prod H(i)^v_i * g^mu (mod N)."""
    N = pk.N
    lhs = pow(T, pk.e, N)
    rhs = (_rhs_hash_part(pk, fid, coeffs) * pow(pk.g, mu, N)) % N
    return lhs == rhs


# ---------------------------------------------------------- batch auditing --
def verify_batch_naive(pk, items):
    """items: list of (fid, coeffs, mu, T) under ONE key (N,e,g).
    (prod T_j)^e == prod_j[ prod H^v ] * g^(sum mu_j).  Unsound vs cancelling errors."""
    N = pk.N
    T_all, h_all, mu_all = 1, 1, 0
    for fid, coeffs, mu, T in items:
        T_all = (T_all * T) % N
        h_all = (h_all * _rhs_hash_part(pk, fid, coeffs)) % N
        mu_all += mu
    return pow(T_all, pk.e, N) == (h_all * pow(pk.g, mu_all, N)) % N


def verify_batch_smallexp(pk, items, rng, lam=64):
    """Small-exponent batch test (Bellare-Garay-Rabin): random lam-bit delta_j per proof."""
    N = pk.N
    T_all, h_all, mu_all = 1, 1, 0
    for fid, coeffs, mu, T in items:
        delta = rng.randrange(1, 2 ** lam)
        T_all = (T_all * pow(T, delta, N)) % N
        h_all = (h_all * pow(_rhs_hash_part(pk, fid, coeffs), delta, N)) % N
        mu_all += delta * mu
    return pow(T_all, pk.e, N) == (h_all * pow(pk.g, mu_all, N)) % N


# -------------------------------------------------------- corruption model --
def corrupt(blocks, fraction, rng):
    """CSP silently alters round(fraction*n) randomly chosen blocks. Returns (blocks', set(idx))."""
    b2 = list(blocks)
    k = int(round(len(b2) * fraction))
    idx = set(rng.sample(range(len(b2)), k)) if k else set()
    for i in idx:
        b2[i] = (b2[i] + rng.randrange(1, 1000)) % (2 ** 16)   # always != original
    return b2, idx


# ------------------------------------------- analytic detection probability -
def p_detect_exact(n, k, c):
    """Exact (hypergeometric, sampling WITHOUT replacement): 1 - C(n-k,c)/C(n,c)."""
    if k <= 0:
        return 0.0
    if c > n - k:
        return 1.0
    return 1.0 - math.comb(n - k, c) / math.comb(n, c)


def p_detect_wr(n, k, c):
    """Classical with-replacement approximation 1-((n-k)/n)^c (a conservative lower bound)."""
    return 1.0 - ((n - k) / n) ** c
