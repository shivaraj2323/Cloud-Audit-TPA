"""Experiment 3 -- sequential vs batch verification (shared key domain), R replicates, plus exponent micro-benchmark.
usage: python exp3_batch.py --bits 1024 --reps 10"""
import argparse, json, random, time
import audit_scheme as A

USERS = [1, 5, 10, 20]
N_BLOCKS, C = 300, 50
SEED_BASE = 400

ap = argparse.ArgumentParser()
ap.add_argument("--bits", type=int, default=1024)
ap.add_argument("--reps", type=int, default=10)
a = ap.parse_args()

records = []
micro = []
for rep in range(a.reps):
    rng = random.Random(SEED_BASE + rep)
    pk, d = A.keygen(a.bits, rng)                    # one shared key domain for all users
    max_u = max(USERS)
    items = []
    for u in range(max_u):
        fid = f"user{u}"
        blocks = [rng.randrange(0, 5000) for _ in range(N_BLOCKS)]
        Q = A.challenge(N_BLOCKS, C, rng)
        tg = A.gen_tags(pk, d, fid, blocks, indices=Q.keys())     # tags only for challenged blocks (untimed setup)
        mu, T = A.gen_proof(pk, blocks, tg, Q)
        items.append((fid, Q, mu, T))
    A.verify(pk, *items[0][:1], items[0][1], items[0][2], items[0][3])   # warm-up
    for U in USERS:
        sub = items[:U]
        t0 = time.perf_counter()
        ok_seq = all(A.verify(pk, fid, Q, mu, T) for fid, Q, mu, T in sub)
        t1 = time.perf_counter()
        ok_nv = A.verify_batch_naive(pk, sub)
        t2 = time.perf_counter()
        ok_se = A.verify_batch_smallexp(pk, sub, rng)
        t3 = time.perf_counter()
        assert ok_seq and ok_nv and ok_se
        records.append({"rep": rep, "users": U, "sequential_ms": (t1 - t0) * 1e3,
                        "batch_naive_ms": (t2 - t1) * 1e3, "batch_smallexp_ms": (t3 - t2) * 1e3})
    # micro-benchmark: cost of one modular exponentiation by exponent length (this key)
    base = rng.randrange(2, pk.N - 1)
    row = {"rep": rep}
    for label, ebits in [("e16", 16), ("e17_public_e", 17), ("e40_mu", 40), ("e64_delta", 64), ("e_full", a.bits)]:
        exps = [rng.getrandbits(ebits) | (1 << (ebits - 1)) for _ in range(200 if ebits < 100 else 10)]
        t0 = time.perf_counter()
        for x in exps:
            pow(base, x, pk.N)
        row[label + "_ms"] = (time.perf_counter() - t0) * 1e3 / len(exps)
    micro.append(row)
    print(f"[exp3 {a.bits}b] rep {rep+1}/{a.reps} done: U=20 seq {records[-1]['sequential_ms']:.1f} naive {records[-1]['batch_naive_ms']:.1f} "
          f"smallexp {records[-1]['batch_smallexp_ms']:.1f} ms", flush=True)

json.dump({"bits": a.bits, "reps": a.reps, "n_blocks": N_BLOCKS, "c": C, "users": USERS, "records": records, "micro": micro},
          open(f"results/exp3_batch_{a.bits}.json", "w"), indent=1)
