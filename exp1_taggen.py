"""Experiment 1 -- tag-generation cost vs file size, R independently seeded replicates.
usage: python exp1_taggen.py --bits 1024 --reps 10"""
import argparse, json, random, time
import audit_scheme as A

SIZES = [100, 200, 400, 800, 1600, 3200]
SEED_BASE = 100

ap = argparse.ArgumentParser()
ap.add_argument("--bits", type=int, default=1024)
ap.add_argument("--reps", type=int, default=10)
a = ap.parse_args()

records = []
for rep in range(a.reps):
    rng = random.Random(SEED_BASE + rep)             # one independent seed per replicate
    pk, d = A.keygen(a.bits, rng)                    # fresh key per replicate (not timed)
    A.gen_tag(pk, d, "warmup", 0, 1)                 # warm-up (not timed)
    for n in SIZES:
        blocks = [rng.randrange(0, 5000) for _ in range(n)]
        t0 = time.perf_counter()
        A.gen_tags(pk, d, f"f{rep}", blocks)
        dt = time.perf_counter() - t0
        records.append({"rep": rep, "seed": SEED_BASE + rep, "n_blocks": n, "seconds": dt, "ms_per_block": dt * 1000 / n})
    print(f"[exp1 {a.bits}b] rep {rep+1}/{a.reps}: " + " ".join(f"{r['ms_per_block']:.2f}" for r in records[-len(SIZES):]) + " ms/block", flush=True)

json.dump({"bits": a.bits, "reps": a.reps, "sizes": SIZES, "records": records},
          open(f"results/exp1_taggen_{a.bits}.json", "w"), indent=1)
