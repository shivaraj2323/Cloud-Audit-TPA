"""Experiment 4b -- sensitivity analysis of the trust layer (fast path, 2000 runs per cell, 60 rounds) and long horizons.
usage: python exp4b_sensitivity.py"""
import json
import numpy as np
import audit_scheme as A
from sim_fast import simulate, p_d_of
from stats_util import wilson

RUNS, ROUNDS = 2000, 60
BASE = dict(alpha=0.15, theta=0.4, p_spot=0.25, n=400, c=60, f=0.05)
SWEEPS = {"alpha": [0.05, 0.10, 0.15, 0.30, 0.50], "theta": [0.4, 0.5, 0.6, 0.7, 0.8],
          "p_spot": [0.05, 0.10, 0.25, 0.50, 1.00], "c": [20, 40, 60, 100, 150],
          "n": [200, 400, 800, 1600], "f": [0.01, 0.02, 0.05, 0.10]}
CASES = [("colluding", 0.10), ("colluding", 0.30), ("colluding", 0.60), ("colluding", 1.00),
         ("honest_under_corruption", 0.30), ("honest_under_corruption", 1.00)]
rng = np.random.default_rng(7)


def cell(params, mode, rho, rounds=ROUNDS, runs=RUNS):
    p_d = p_d_of(params["n"], params["f"], params["c"])
    r = simulate(rho, params["alpha"], params["theta"], params["p_spot"], p_d, rounds, runs, rng, mode)
    fl = r["first_flag"]; k = int((fl > 0).sum())
    lo, hi = wilson(k, runs)
    return {"p_d": p_d, "flagged": k, "runs": runs, "p_flag": k / runs, "ci_lo": lo, "ci_hi": hi,
            "mean_flag_round": float(fl[fl > 0].mean()) if k else None, "mean_final_tr": float(r["final"].mean()),
            "stationary_mean_theory": 1 - rho * p_d if mode == "colluding" else 1 - rho * 2 * p_d * (1 - p_d)}


out = {"base": BASE, "runs": RUNS, "rounds": ROUNDS, "sweeps": [], "horizon": [], "p_d_base": p_d_of(400, 0.05, 60)}
for param, vals in SWEEPS.items():
    for v in vals:
        pr = dict(BASE); pr[param] = v
        for mode, rho in CASES:
            out["sweeps"].append({"param": param, "value": v, "mode": mode, "rho": rho, **cell(pr, mode, rho)})
    print("sweep done:", param, flush=True)

# long horizons: P(flagged within T rounds), baseline and tuned thresholds
for theta in (0.4, 0.7):
    pr = dict(BASE); pr["theta"] = theta
    for mode, rho in CASES:
        p_d = p_d_of(pr["n"], pr["f"], pr["c"])
        r = simulate(rho, pr["alpha"], theta, pr["p_spot"], p_d, 2000, RUNS, rng, mode)
        fl = r["first_flag"]
        row = {"theta": theta, "mode": mode, "rho": rho}
        for T in (60, 120, 300, 1000, 2000):
            row[f"p_flag_{T}"] = float(((fl > 0) & (fl <= T)).mean())
        out["horizon"].append(row)
json.dump(out, open("results/exp4b_sensitivity.json", "w"), indent=1)
print("exp4b done")
