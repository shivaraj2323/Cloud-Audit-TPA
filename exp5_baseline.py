"""Experiment 5 -- baseline comparison of auditor-accountability mechanisms (fast path, 2000 runs, 60 rounds).

Schemes (all face the same threat: a colluding TPA that reports PASS while the CSP corrupts 5% of blocks):
  S0 single trusted TPA, no accountability  -- Ateniese et al. [1], Wang et al. [2],[3] and the other 'None' rows of Table 1
  S1 proposed layer, default parameters      (p_spot=.25, alpha=.15, theta=.4)
  S2 proposed layer, tuned threshold         (p_spot=.25, alpha=.15, theta=.7)
  S3 proposed layer with IV every round      (p_spot=1.0, alpha=.15, theta=.4)  -- full redundant re-audit
  S4 committee of m auditors, majority vote  -- computational ABSTRACTION of the audit-redundancy core of the
     blockchain-DAO auditing of Shu et al. [11] (m=3 and m=5; one auditor colluding). The blockchain, smart-contract and
     incentive layers are NOT modelled, so committee costs are optimistic lower bounds.
Committee colluder-flagging uses the same EWMA/threshold applied to agreement-with-consensus every round.
Metric 'accepted false passes' = collusion rounds in which NO non-colluding verifier detected the corruption that round.
usage: python exp5_baseline.py"""
import json
import numpy as np
from sim_fast import p_d_of
from stats_util import wilson

RUNS, ROUNDS = 2000, 60
ALPHA = 0.15
P_D = p_d_of(400, 0.05, 60)
rng = np.random.default_rng(9)


def proposed(rho, p_spot, theta):
    tr = np.ones(RUNS); first = np.zeros(RUNS, int); accepted = np.zeros(RUNS); n_mal = np.zeros(RUNS)
    acc_before_flag = np.zeros(RUNS)
    for t in range(1, ROUNDS + 1):
        spot = rng.random(RUNS) < p_spot; mal = rng.random(RUNS) < rho; det = rng.random(RUNS) < P_D
        caught = spot & mal & det
        acc = mal & ~caught
        n_mal += mal; accepted += acc
        acc_before_flag += acc & (first == 0)
        tr = np.where(spot, (1 - ALPHA) * tr + ALPHA * np.where(caught, 0.0, 1.0), tr)
        first[(tr < theta) & (first == 0)] = t
    return first, accepted, n_mal, acc_before_flag


def committee(rho, m, theta):
    tr = np.ones(RUNS); first = np.zeros(RUNS, int); accepted = np.zeros(RUNS); n_mal = np.zeros(RUNS)
    acc_before_flag = np.zeros(RUNS); need = m // 2 + 1
    for t in range(1, ROUNDS + 1):
        mal = rng.random(RUNS) < rho
        fails = rng.binomial(m - 1, P_D, RUNS) * mal           # FAIL votes from the m-1 honest auditors
        consensus_fail = fails >= need
        acc = mal & ~consensus_fail
        n_mal += mal; accepted += acc
        acc_before_flag += acc & (first == 0)
        score = np.where(mal & consensus_fail, 0.0, 1.0)       # colluder votes PASS; disagrees iff consensus = FAIL
        tr = (1 - ALPHA) * tr + ALPHA * score
        first[(tr < theta) & (first == 0)] = t
    return first, accepted, n_mal, acc_before_flag


def summarise(name, cost_units, first, accepted, n_mal, abf, rho, never_flag=False):
    k = 0 if never_flag else int((first > 0).sum()); lo, hi = wilson(k, RUNS)
    return {"scheme": name, "rho": rho, "audits_per_round": cost_units,
            "false_pass_rate": float(accepted.sum() / max(n_mal.sum(), 1)),
            "mean_false_passes_per_60_rounds": float(accepted.mean()),
            "mean_false_passes_before_flag": float(abf.mean()),
            "flagged": k, "runs": RUNS, "p_flag": k / RUNS, "ci_lo": lo, "ci_hi": hi,
            "mean_flag_round": float(first[first > 0].mean()) if k else None}


out = {"p_d": P_D, "runs": RUNS, "rounds": ROUNDS, "rows": []}
for rho in (0.3, 0.6, 1.0):
    mal = rng.random((RUNS, ROUNDS)) < rho
    out["rows"].append(summarise("S0 single TPA, no accountability [1-3]", 1.0, np.zeros(RUNS, int), mal.sum(1).astype(float),
                                 mal.sum(1).astype(float), mal.sum(1).astype(float), rho, never_flag=True))
    out["rows"].append(summarise("S1 proposed (theta=0.4)", 1.25, *proposed(rho, 0.25, 0.4), rho))
    out["rows"].append(summarise("S2 proposed (theta=0.7)", 1.25, *proposed(rho, 0.25, 0.7), rho))
    out["rows"].append(summarise("S3 proposed, IV every round (theta=0.4)", 2.0, *proposed(rho, 1.0, 0.4), rho))
    out["rows"].append(summarise("S4a committee m=3 majority (BDPA-style abstraction [11])", 3.0, *committee(rho, 3, 0.4), rho))
    out["rows"].append(summarise("S4b committee m=5 majority (BDPA-style abstraction [11])", 5.0, *committee(rho, 5, 0.4), rho))
for r in out["rows"]:
    print(f"rho={r['rho']:.1f} {r['scheme'][:52]:52s} cost={r['audits_per_round']:.2f} FP={r['false_pass_rate']:.3f} flag={r['p_flag']:.3f}")
json.dump(out, open("results/exp5_baseline.json", "w"), indent=1)
