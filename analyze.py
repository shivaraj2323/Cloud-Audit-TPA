"""Reduce raw results/*.json to results/summary.json (every number quoted in the paper comes from here)."""
import json, os
import numpy as np
import audit_scheme as A
from stats_util import wilson, mean_std

R = lambda f: json.load(open(os.path.join("results", f)))
S = {"env": R("env_info.json")}


def linfit(x, y):
    x, y = np.asarray(x, float), np.asarray(y, float)
    b, a = np.polyfit(x, y, 1)
    ss_res = ((y - (a + b * x)) ** 2).sum(); ss_tot = ((y - y.mean()) ** 2).sum()
    return {"intercept": float(a), "slope": float(b), "r2": float(1 - ss_res / ss_tot)}


# ---------------- Exp 1
S["exp1"] = {}
for bits in (1024, 2048):
    d = R(f"exp1_taggen_{bits}.json"); rec = d["records"]; rows = []
    for n in d["sizes"]:
        s = [r["seconds"] for r in rec if r["n_blocks"] == n]; m = [r["ms_per_block"] for r in rec if r["n_blocks"] == n]
        rows.append({"n": n, "sec_mean": mean_std(s)[0], "sec_std": mean_std(s)[1], "ms_mean": mean_std(m)[0], "ms_std": mean_std(m)[1]})
    allm = [r["ms_per_block"] for r in rec]
    per_rep = [np.mean([r["ms_per_block"] for r in rec if r["rep"] == k]) for k in range(d["reps"])]
    S["exp1"][bits] = {"reps": d["reps"], "rows": rows, "overall_ms_per_block": mean_std(per_rep),
                       "fit_seconds_vs_n": linfit([r["n"] for r in rows], [r["sec_mean"] for r in rows])}

# ---------------- Exp 2a
S["exp2a"] = {}
for bits in (1024, 2048):
    d = R(f"exp2a_cost_{bits}.json"); rec = d["records"]; rows = []
    for c in d["c_list"]:
        row = {"c": c}
        for k in ("challenge_ms", "proof_ms", "verify_ms", "total_ms"):
            m, s = mean_std([r[k] for r in rec if r["c"] == c]); row[k + "_mean"] = m; row[k + "_std"] = s
        rows.append(row)
    fit = linfit([r["c"] for r in rows], [r["total_ms_mean"] for r in rows])
    S["exp2a"][bits] = {"reps": d["reps"], "rows": rows, "fit_total_ms_vs_c": fit,
                        "pred_c60_ms": fit["intercept"] + fit["slope"] * 60}

# ---------------- Exp 2b
d = R("exp2b_detection_1024.json"); rows = []
for r in d["records"]:
    k, n = r["detected"], r["trials"]; lo, hi = wilson(k, n)
    rows.append({**r, "emp": k / n, "ci_lo": lo, "ci_hi": hi,
                 "exact_in_ci": lo <= r["theory_exact"] <= hi, "wr_in_ci": lo <= r["theory_with_replacement"] <= hi,
                 "diff_exact": k / n - r["theory_exact"], "diff_wr": k / n - r["theory_with_replacement"]})
S["exp2b"] = {"trials": d["trials"], "rows": rows,
              "mean_abs_diff_exact": float(np.mean([abs(r["diff_exact"]) for r in rows])),
              "max_abs_diff_exact": float(np.max([abs(r["diff_exact"]) for r in rows])),
              "mean_abs_diff_wr": float(np.mean([abs(r["diff_wr"]) for r in rows])),
              "max_abs_diff_wr": float(np.max([abs(r["diff_wr"]) for r in rows])),
              "n_cells": len(rows), "exact_in_ci": int(sum(r["exact_in_ci"] for r in rows)),
              "wr_in_ci": int(sum(r["wr_in_ci"] for r in rows)),
              "agreement": int(sum(r["crypto_sampling_agreement"] for r in rows)), "agreement_total": int(sum(r["trials"] for r in rows))}

# ---------------- Exp 3
S["exp3"] = {}
for bits in (1024, 2048):
    d = R(f"exp3_batch_{bits}.json"); rec = d["records"]; rows = []
    for U in d["users"]:
        sub = [r for r in rec if r["users"] == U]
        row = {"users": U}
        for k in ("sequential_ms", "batch_naive_ms", "batch_smallexp_ms"):
            row[k + "_mean"], row[k + "_std"] = mean_std([r[k] for r in sub])
        sp_n = [r["sequential_ms"] / r["batch_naive_ms"] for r in sub]; sp_s = [r["sequential_ms"] / r["batch_smallexp_ms"] for r in sub]
        row["speedup_naive_mean"], row["speedup_naive_std"] = mean_std(sp_n)
        row["speedup_smallexp_mean"], row["speedup_smallexp_std"] = mean_std(sp_s)
        rows.append(row)
    micro = {k: float(np.mean([m[k] for m in d["micro"]])) for k in d["micro"][0] if k != "rep"}
    ceiling = 1 + (micro["e17_public_e_ms"] + micro["e40_mu_ms"]) / (d["c"] * micro["e16_ms"])
    S["exp3"][bits] = {"reps": d["reps"], "c": d["c"], "rows": rows, "micro": micro, "naive_speedup_ceiling_est": float(ceiling)}

# ---------------- Exp 4 (crypto path)
d = R("exp4_trust.json"); P = d["params"]; pd_ = P["p_detect_exact"]; E4 = {"params": P, "scen": {}}
for tag, sc in d["scenarios"].items():
    runs = sc["runs"]; fin = np.array([r["history"][-1] for r in runs]); fl = [r["flagged_round"] for r in runs if r["flagged_round"]]
    q = sc["rho"] * pd_ if sc["mode"] == "colluding" else sc["rho"] * 2 * pd_ * (1 - pd_)
    t = P["rounds"]; ex = (1 - q) + q * (1 - P["alpha"] * P["p_spot"]) ** t
    lo, hi = wilson(len(fl), len(runs))
    hist = np.array([r["history"] for r in runs])
    E4["scen"][tag] = {"mode": sc["mode"], "rho": sc["rho"], "final_mean": float(fin.mean()), "final_std": float(fin.std(ddof=1)),
                       "final_min": float(fin.min()), "final_max": float(fin.max()), "flagged": len(fl), "runs": len(runs),
                       "flag_ci": [lo, hi], "flag_round_mean": float(np.mean(fl)) if fl else None,
                       "flag_round_std": float(np.std(fl, ddof=1)) if len(fl) > 1 else None,
                       "flag_round_min": min(fl) if fl else None, "flag_round_max": max(fl) if fl else None,
                       "spot_checks_mean": float(np.mean([r["n_spot"] for r in runs])),
                       "mismatch_mean": float(np.mean([r["n_mismatch"] for r in runs])),
                       "malicious_rounds_mean": float(np.mean([r["n_malicious_rounds"] for r in runs])),
                       "q_per_spotcheck": q, "stationary_mean": 1 - q, "theory_E_final": ex,
                       "theory_flag_possible_in_mean": (1 - q) < P["theta"]}
S["exp4"] = E4

# ---------------- Exp 4b + cross-validation, Exp 5
b = R("exp4b_sensitivity.json"); S["exp4b"] = b
xv = []
for tag, mode, rho in [("collude_10", "colluding", .1), ("collude_30", "colluding", .3), ("collude_60", "colluding", .6),
                       ("honest_tpa_csp_corrupts_30", "honest_under_corruption", .3)]:
    base = [r for r in b["sweeps"] if r["param"] == "alpha" and r["value"] == 0.15 and r["mode"] == mode and r["rho"] == rho][0]
    c = E4["scen"][tag]
    xv.append({"scenario": tag, "crypto_flagged": c["flagged"], "crypto_runs": c["runs"], "crypto_ci": c["flag_ci"],
               "fast_p_flag": base["p_flag"], "fast_ci": [base["ci_lo"], base["ci_hi"]], "fast_runs": base["runs"],
               "crypto_final_mean": c["final_mean"], "fast_final_mean": base["mean_final_tr"],
               "overlap": not (c["flag_ci"][1] < base["ci_lo"] or base["ci_hi"] < c["flag_ci"][0])})
S["crossval"] = xv
e5 = R("exp5_baseline.json"); S["exp5"] = e5
for bits in ("1024", "2048"):
    S.setdefault("audit_c60_ms", {})[bits] = S["exp2a"][int(bits)]["pred_c60_ms"]
json.dump(S, open("results/summary.json", "w"), indent=1, default=float)
print("summary.json written")
