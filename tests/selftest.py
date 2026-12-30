"""Sanity tests: correctness, detection, and the batch-verification soundness gap.  Run: python tests/selftest.py"""
import os, random, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import audit_scheme as A

rng = random.Random(12345)
pk, d = A.keygen(1024, rng)
assert pk.bits == 1024 and pow(pow(5, d, pk.N), pk.e, pk.N) == 5
n = 200
blocks = [rng.randrange(0, 5000) for _ in range(n)]
tags = A.gen_tags(pk, d, "f0", blocks)

# 1. completeness: honest proof always verifies, using ONLY the public key
for _ in range(20):
    Q = A.challenge(n, 30, rng)
    mu, T = A.gen_proof(pk, blocks, tags, Q)
    assert A.verify(pk, "f0", Q, mu, T)

# 2. a proof fails exactly when a corrupted block was sampled
bad, idx = A.corrupt(blocks, 0.05, rng)
caught = missed = 0
for _ in range(200):
    Q = A.challenge(n, 30, rng)
    mu, T = A.gen_proof(pk, bad, tags, Q)
    ok = A.verify(pk, "f0", Q, mu, T)
    hit = bool(idx & set(Q))
    assert ok == (not hit), "verify result must equal 'no corrupted block sampled'"
    caught += (not ok); missed += ok
print(f"detection check passed ({caught} caught, {missed} missed, all consistent with sampling)")

# 3. batch: honest proofs pass in both variants
items = []
for u in range(5):
    fid = f"user{u}"
    bl = [rng.randrange(0, 5000) for _ in range(100)]
    Q = A.challenge(100, 20, rng)
    tg = A.gen_tags(pk, d, fid, bl, indices=Q.keys())
    mu, T = A.gen_proof(pk, bl, tg, Q)
    items.append((fid, Q, mu, T))
assert A.verify_batch_naive(pk, items) and A.verify_batch_smallexp(pk, items, rng)

# 4. cancelling-errors attack: two INVALID proofs whose errors cancel
r = rng.randrange(2, pk.N - 1)
f1, Q1, mu1, T1 = items[0]; f2, Q2, mu2, T2 = items[1]
forged = [(f1, Q1, mu1, (T1 * r) % pk.N), (f2, Q2, mu2, (T2 * pow(r, -1, pk.N)) % pk.N)]
assert not A.verify(pk, f1, Q1, mu1, forged[0][3]) and not A.verify(pk, f2, Q2, mu2, forged[1][3])
naive_accepts = A.verify_batch_naive(pk, forged)
smallexp_accepts = A.verify_batch_smallexp(pk, forged, rng)
print("naive batch accepts forged pair:", naive_accepts, "| small-exponent batch accepts:", smallexp_accepts)
assert naive_accepts and not smallexp_accepts
print("ALL SELF-TESTS PASSED")
