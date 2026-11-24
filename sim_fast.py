"""Vectorised (numpy) simulation of the trust layer, used for sensitivity sweeps, long horizons and baselines.

Detection outcome of a c-block audit on a round whose data are corrupted (k of n blocks) is Bernoulli(p_d) with
p_d = exact hypergeometric detection probability.  This is exactly the event the cryptographic verifier reports
(Exp. 2b: crypto verdict == 'a corrupted block was sampled' in 100% of trials), so the fast path reproduces the
crypto-path statistics (cross-validated against Exp. 4 in analyze.py)."""
import numpy as np
import audit_scheme as A


def p_d_of(n, frac, c):
    return A.p_detect_exact(n, int(round(n * frac)), c)


def simulate(rho, alpha, theta, p_spot, p_d, rounds, runs, rng, mode="colluding"):
    """Returns dict(first_flag[runs] (0 = never flagged, else 1-indexed round), final[runs])."""
    tr = np.ones(runs)
    first = np.zeros(runs, dtype=int)
    for t in range(1, rounds + 1):
        spot = rng.random(runs) < p_spot
        mal = rng.random(runs) < rho
        det_iv = rng.random(runs) < p_d
        if mode == "colluding":
            mismatch = mal & det_iv                               # TPA reports PASS; IV detects w.p. p_d
        else:                                                     # honest TPA, own independent sample
            det_tpa = rng.random(runs) < p_d
            mismatch = mal & (det_iv != det_tpa)
        score = np.where(mismatch, 0.0, 1.0)
        tr = np.where(spot, (1 - alpha) * tr + alpha * score, tr)
        newly = (tr < theta) & (first == 0)
        first[newly] = t
    return {"first_flag": first, "final": tr}
