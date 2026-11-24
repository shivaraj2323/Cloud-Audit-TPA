"""Experiment 2a -- challenge / proof / verify cost vs sampled blocks c (n = 1000), R replicates.
usage: python exp2a_audit_round.py --bits 1024 --reps 10"""
import argparse, json, random, time
import audit_scheme as A

N_BLOCKS = 1000
C_LIST = [10, 50, 100, 200, 300, 460, 600, 800, 1000]
SEED_BASE = 200

ap = argparse.ArgumentParser()
ap.add_argument("--bits", type=int, default=1024)
ap.add_argument("--reps", type=int, default=10)
a = ap.parse_args()

records = []
for rep in range(a.reps):
    rng = random.Random(SEED_BASE + rep)
    pk, d = A.keygen(a.bits, rng)
    blocks = [rng.randrange(0, 5000) for _ in range(N_BLOCKS)]
    fid = f"f{rep}"
    tags = A.gen_tags(pk, d, fid, blocks)            # not timed here (Exp. 1)
    # warm-up audit
    Q = A.challenge(N_BLOCKS, 10, rng); mu, T = A.gen_proof(pk, blocks, tags, Q); A.verify(pk, fid, Q, mu, T)
    for c in C_LIST:
        t0 = time.perf_counter(); Q = A.challenge(N_BLOCKS, c, rng)
        t1 = time.perf_counter(); mu, T = A.gen_proof(pk, blocks, tags, Q)
        t2 = time.perf_counter(); ok = A.verify(pk, fid, Q, mu, T)
        t3 = time.perf_counter()
        assert ok
        records.append({"rep": rep, "seed": SEED_BASE + rep, "c": c, "challenge_ms": (t1 - t0) * 1e3,
                        "proof_ms": (t2 - t1) * 1e3, "verify_ms": (t3 - t2) * 1e3, "total_ms": (t3 - t0) * 1e3})
    print(f"[exp2a {a.bits}b] rep {rep+1}/{a.reps} done (c=1000 total {records[-1]['total_ms']:.1f} ms)", flush=True)

json.dump({"bits": a.bits, "reps": a.reps, "n_blocks": N_BLOCKS, "c_list": C_LIST, "records": records},
          open(f"results/exp2a_cost_{a.bits}.json", "w"), indent=1)
