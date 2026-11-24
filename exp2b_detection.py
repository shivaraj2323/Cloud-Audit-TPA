"""Experiment 2b -- empirical corruption-detection probability with REAL cryptographic verification.
Each (fraction, c, trial) uses its OWN independently seeded random.Random (no shared stream).
usage: python exp2b_detection.py --bits 1024 --trials 1000"""
import argparse, json, random, time
import audit_scheme as A

N_BLOCKS = 1000
FRACS = [0.01, 0.02, 0.05, 0.10, 0.20]
C_LIST = [30, 100, 300, 460]
SEED_BASE = 300

ap = argparse.ArgumentParser()
ap.add_argument("--bits", type=int, default=1024)
ap.add_argument("--trials", type=int, default=1000)
a = ap.parse_args()

krng = random.Random(SEED_BASE)
pk, d = A.keygen(a.bits, krng)
blocks = [krng.randrange(0, 5000) for _ in range(N_BLOCKS)]
tags = A.gen_tags(pk, d, "F", blocks)

import os
PART = f"results/exp2b_partial_{a.bits}.json"      # checkpoint: cells are deterministic (per-trial seeds), so resuming is exact
out = json.load(open(PART)) if os.path.exists(PART) else []
done = {(r["frac"], r["c"]) for r in out}
t_start = time.time()
for frac in FRACS:
    for c in C_LIST:
        if (frac, c) in done:
            continue
        detected = agree = 0
        for trial in range(a.trials):
            rng = random.Random(f"{SEED_BASE}|{frac}|{c}|{trial}")   # independent seed per trial
            bad, idx = A.corrupt(blocks, frac, rng)
            Q = A.challenge(N_BLOCKS, c, rng)
            mu, T = A.gen_proof(pk, bad, tags, Q)
            ok = A.verify(pk, "F", Q, mu, T)
            hit = bool(idx & set(Q))
            detected += (not ok)
            agree += ((not ok) == hit)       # crypto verdict vs. "a corrupted block was sampled"
        k = int(round(N_BLOCKS * frac))
        out.append({"frac": frac, "k_corrupt": k, "c": c, "trials": a.trials, "detected": detected,
                    "crypto_sampling_agreement": agree,
                    "theory_exact": A.p_detect_exact(N_BLOCKS, k, c),
                    "theory_with_replacement": A.p_detect_wr(N_BLOCKS, k, c)})
        print(f"[exp2b {a.bits}b] frac={frac:.2f} c={c:3d} emp={detected/a.trials:.3f} exact={out[-1]['theory_exact']:.3f} "
              f"wr={out[-1]['theory_with_replacement']:.3f} agree={agree}/{a.trials}  ({time.time()-t_start:.0f}s)", flush=True)
        json.dump(out, open(PART, "w"))

out.sort(key=lambda r: (r["frac"], r["c"]))
json.dump({"bits": a.bits, "n_blocks": N_BLOCKS, "trials": a.trials, "records": out},
          open(f"results/exp2b_detection_{a.bits}.json", "w"), indent=1)
