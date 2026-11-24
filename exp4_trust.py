"""Experiment 4 -- EWMA trust score under TPA-CSP collusion, REAL cryptographic audits.

Per round: with prob rho the CSP corrupts 5% of blocks AND the (colluding) TPA reports PASS without auditing.
With prob P_SPOT the Independent Verifier (IV) draws its own challenge, obtains a proof from the CSP and verifies it
with the public key; score = 1 if IV verdict == TPA report else 0; Tr <- (1-alpha) Tr + alpha*score; flag when Tr < theta.
Extra scenario 'honest_under_corruption': TPA is HONEST (performs its own c-block audit and reports the true verdict)
while the CSP corrupts data in a fraction of rounds -- measures false mismatches caused purely by sampling.

Rounds are 1-indexed; flagged_round = first round t with Tr_t < theta.  Each (run, scenario) has its own seeded RNG.
usage: python exp4_trust.py [--runs 30] [--bits 1024]"""
import argparse, json, random
import audit_scheme as A

ROUNDS, N_BLOCKS, C, CORRUPT_FRAC = 60, 400, 60, 0.05
P_SPOT, ALPHA, THETA = 0.25, 0.15, 0.4
SEED0 = 1000
SCENARIOS = [("honest_0", "colluding", 0.0), ("collude_10", "colluding", 0.10),
             ("collude_30", "colluding", 0.30), ("collude_60", "colluding", 0.60),
             ("honest_tpa_csp_corrupts_30", "honest_under_corruption", 0.30)]

ap = argparse.ArgumentParser()
ap.add_argument("--runs", type=int, default=30)
ap.add_argument("--bits", type=int, default=1024)
a = ap.parse_args()

krng = random.Random(9999)
pk, d = A.keygen(a.bits, krng)
blocks = [krng.randrange(0, 5000) for _ in range(N_BLOCKS)]
tags = A.gen_tags(pk, d, "F", blocks)


def one_run(mode, rho, seed, tag):
    rng = random.Random(f"{seed}|{tag}")
    tr, hist, flagged = 1.0, [], None
    n_spot = n_mal = n_mis = 0
    for r in range(1, ROUNDS + 1):
        mal = rng.random() < rho
        data = A.corrupt(blocks, CORRUPT_FRAC, rng)[0] if mal else blocks
        if mode == "colluding":
            tpa_report = True                                   # colluding/lazy TPA always reports PASS
        else:                                                   # honest TPA audits with its own challenge
            Qt = A.challenge(N_BLOCKS, C, rng)
            mu, T = A.gen_proof(pk, data, tags, Qt)
            tpa_report = A.verify(pk, "F", Qt, mu, T)
        n_mal += mal
        if rng.random() < P_SPOT:                               # independent spot-check by the IV
            Qi = A.challenge(N_BLOCKS, C, rng)
            mu, T = A.gen_proof(pk, data, tags, Qi)
            iv = A.verify(pk, "F", Qi, mu, T)
            score = 1.0 if iv == tpa_report else 0.0
            tr = (1 - ALPHA) * tr + ALPHA * score
            n_spot += 1
            n_mis += (score == 0.0)
        hist.append(tr)
        if tr < THETA and flagged is None:
            flagged = r
    return {"seed": seed, "history": hist, "flagged_round": flagged, "n_spot": n_spot, "n_malicious_rounds": n_mal, "n_mismatch": n_mis}


out = {"params": {"rounds": ROUNDS, "n_blocks": N_BLOCKS, "c": C, "corrupt_frac": CORRUPT_FRAC, "p_spot": P_SPOT,
                  "alpha": ALPHA, "theta": THETA, "runs": a.runs, "seed0": SEED0, "modulus_bits": a.bits,
                  "p_detect_exact": A.p_detect_exact(N_BLOCKS, int(round(N_BLOCKS * CORRUPT_FRAC)), C)},
       "scenarios": {}}
for tag, mode, rho in SCENARIOS:
    runs = [one_run(mode, rho, SEED0 + k, tag) for k in range(a.runs)]
    out["scenarios"][tag] = {"mode": mode, "rho": rho, "runs": runs}
    fl = [r["flagged_round"] for r in runs if r["flagged_round"] is not None]
    fin = [r["history"][-1] for r in runs]
    print(f"[exp4] {tag:28s} final mean={sum(fin)/len(fin):.3f} flagged {len(fl)}/{a.runs}", flush=True)
json.dump(out, open("results/exp4_trust.json", "w"))
