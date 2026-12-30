"""Render all figures from results/*.json into figures/*.png"""
import json, os
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import audit_scheme as A

S = json.load(open("results/summary.json"))
os.makedirs("figures", exist_ok=True)
plt.rcParams.update({"font.size": 9, "axes.grid": True, "grid.alpha": .3, "figure.dpi": 100, "savefig.dpi": 220})

# ---- Fig 1: (a) tag generation, (b) total audit time, (c)/(d) components per modulus
fig, axs = plt.subplots(2, 2, figsize=(9, 7.2))
BITS = (("1024", "C0"), ("2048", "C3"))
ax = axs[0, 0]
for bits, col in BITS:
    e = S["exp1"][bits]; rr = e["rows"]; m, sd = e["overall_ms_per_block"]
    ax.errorbar([r["n"] for r in rr], [r["sec_mean"] for r in rr], yerr=[r["sec_std"] for r in rr], marker="o", ms=4, capsize=2,
                color=col, label=f"{bits}-bit: {m:.3g} ± {sd:.2f} ms/block")
ax.set_title(f"(a) Tag generation (mean ± SD, {S['exp1']['1024']['reps']} / {S['exp1']['2048']['reps']} runs)", fontsize=9)
ax.set_xlabel("File size n (blocks)"); ax.set_ylabel("Tag-generation time (s)"); ax.legend(fontsize=7)
ax = axs[0, 1]
for bits, col in BITS:
    e = S["exp2a"][bits]; rr = e["rows"]; fit = e["fit_total_ms_vs_c"]
    ax.errorbar([r["c"] for r in rr], [r["total_ms_mean"] for r in rr], yerr=[r["total_ms_std"] for r in rr], marker="o", ms=4, capsize=2,
                color=col, label=f"{bits}-bit: {fit['slope']:.3f} ms/block, R² = {fit['r2']:.5f}")
ax.set_title("(b) Total audit-round cost (mean ± SD)", fontsize=9)
ax.set_xlabel("Number of sampled blocks c (n = 1000)"); ax.set_ylabel("Total audit-round time (ms)"); ax.legend(fontsize=7)
for ax, bits, tag in ((axs[1, 0], "1024", "c"), (axs[1, 1], "2048", "d")):
    rows = S["exp2a"][bits]["rows"]; c = [r["c"] for r in rows]
    for key, lab, mk in (("challenge_ms", "Challenge generation", "o"), ("proof_ms", "Proof generation (CSP)", "s"), ("verify_ms", "Verification (TPA/IV)", "^")):
        ax.errorbar(c, [r[key + "_mean"] for r in rows], yerr=[r[key + "_std"] for r in rows], marker=mk, ms=4, capsize=2, label=lab)
    ax.set_title(f"({tag}) Components, {bits}-bit modulus (mean ± SD over {S['exp2a'][bits]['reps']} runs)", fontsize=9)
    ax.set_xlabel("Number of sampled blocks c (n = 1000)"); ax.set_ylabel("Time (ms)")
axs[1, 0].legend(fontsize=7)
plt.tight_layout(); plt.savefig("figures/fig1_audit_cost.png"); plt.close()

# ---- Fig 2: detection probability
rows = S["exp2b"]["rows"]; fr = sorted({r["frac"] for r in rows})
fig, axs = plt.subplots(1, 2, figsize=(9, 3.5))
ax = axs[0]
for f in fr:
    rr = [r for r in rows if r["frac"] == f]; c = [r["c"] for r in rr]
    emp = np.array([r["emp"] for r in rr]); lo = np.array([r["ci_lo"] for r in rr]); hi = np.array([r["ci_hi"] for r in rr])
    ax.errorbar(c, emp, yerr=[emp - lo, hi - emp], marker="o", ms=4, capsize=2, label=f"{int(f*100)}% corrupted")
    cc = np.arange(10, 470, 5); k = int(round(1000 * f))
    ax.plot(cc, [A.p_detect_exact(1000, k, int(x)) for x in cc], "--", lw=.8, color=ax.lines[-1].get_color() if ax.lines else None, alpha=.6)
ax.set_xlabel("Number of sampled blocks c"); ax.set_ylabel("Detection probability")
ax.set_title(f"Empirical ({S['exp2b']['trials']} trials, 95% Wilson CI) vs exact (dashed)", fontsize=9); ax.legend(fontsize=7, loc="lower right")
ax = axs[1]
rr = [r for r in rows if r["frac"] == 0.01]; c = [r["c"] for r in rr]
emp = np.array([r["emp"] for r in rr]); lo = np.array([r["ci_lo"] for r in rr]); hi = np.array([r["ci_hi"] for r in rr])
cc = np.arange(10, 470, 2)
ax.plot(cc, [A.p_detect_exact(1000, 10, int(x)) for x in cc], "-", label="Exact (hypergeometric)")
ax.plot(cc, [A.p_detect_wr(1000, 10, int(x)) for x in cc], "--", label="With-replacement bound $1-0.99^c$")
ax.errorbar(c, emp, yerr=[emp - lo, hi - emp], fmt="ko", ms=4, capsize=3, label="Empirical (1% corrupted)")
ax.set_xlabel("Number of sampled blocks c"); ax.set_ylabel("Detection probability"); ax.set_title("1% corruption: bound vs exact", fontsize=9); ax.legend(fontsize=7, loc="lower right")
plt.tight_layout(); plt.savefig("figures/fig2_detection.png"); plt.close()

# ---- Fig 3: trust trajectories (crypto path), mean ± SD, with analytic expectation
raw = json.load(open("results/exp4_trust.json")); P = raw["params"]
fig, ax = plt.subplots(figsize=(6.6, 4.6)); t = np.arange(1, P["rounds"] + 1)
labels = {"honest_0": "Honest TPA (0%)", "collude_10": "Colluding 10%", "collude_30": "Colluding 30%", "collude_60": "Colluding 60%",
          "honest_tpa_csp_corrupts_30": "Honest TPA, CSP corrupts 30%"}
for tag, lab in labels.items():
    H = np.array([r["history"] for r in raw["scenarios"][tag]["runs"]]); m, s = H.mean(0), H.std(0, ddof=1)
    e = S["exp4"]["scen"][tag]
    l, = ax.plot(t, m, label=f"{lab}: final {e['final_mean']:.3f} ± {e['final_std']:.3f}; flagged {e['flagged']}/{e['runs']}")
    ax.fill_between(t, m - s, np.minimum(m + s, 1.0), alpha=.15, color=l.get_color())
    q = e["q_per_spotcheck"]
    ax.plot(t, (1 - q) + q * (1 - P["alpha"] * P["p_spot"]) ** t, ":", color=l.get_color(), lw=1)
ax.axhline(P["theta"], color="r", ls="--", lw=1, label=f"Flag threshold θ = {P['theta']}")
ax.plot([], [], "k:", label="Analytic E[Tr_t] (Prop. 3)")
ax.set_xlabel("Audit round"); ax.set_ylabel("TPA trust score"); ax.set_ylim(0.1, 1.05); ax.legend(fontsize=7, loc="lower left")
plt.tight_layout(); plt.savefig("figures/fig3_trust.png"); plt.close()

# ---- Fig 4: sensitivity (a)-(f) and long horizons (g)-(h)
b = S["exp4b"]["sweeps"]; hz = S["exp4b"]["horizon"]
fig, axs = plt.subplots(3, 3, figsize=(9.6, 8.4))
spec = [("theta", "Flag threshold θ"), ("p_spot", "Spot-check probability"), ("alpha", "EWMA learning rate α"),
        ("c", "Sample size c of the IV (n = 400)"), ("f", "Corrupted fraction f"), ("n", "File size n (c = 60)")]
cases = [("colluding", .10, "colluding 10%"), ("colluding", .30, "colluding 30%"), ("colluding", .60, "colluding 60%"), ("colluding", 1.0, "colluding 100%"),
         ("honest_under_corruption", 1.0, "HONEST TPA, CSP corrupts every round (false flag)")]
style = lambda mode: {"marker": "o", "ms": 3, "ls": "-" if mode == "colluding" else "--", "color": None if mode == "colluding" else "k"}
for ax, (param, lab) in zip(axs.ravel(), spec):
    for mode, rho, name in cases:
        rr = sorted([r for r in b if r["param"] == param and r["mode"] == mode and r["rho"] == rho], key=lambda r: r["value"])
        ax.plot([r["value"] for r in rr], [r["p_flag"] for r in rr], label=name, **style(mode))
    ax.set_xlabel(lab); ax.set_ylabel("P(flagged within 60 rounds)")
    if param in ("theta", "p_spot", "alpha"):
        vals = sorted({r["value"] for r in b if r["param"] == param})
        if param != "theta":
            ax.set_xscale("log")
        ax.set_xticks(vals); ax.set_xticklabels([f"{v:g}" for v in vals]); ax.minorticks_off()
HORIZONS = (60, 120, 300, 1000, 2000)
for ax, theta in zip(axs[2, :2], (0.4, 0.7)):
    for mode, rho, name in cases:
        row = next(r for r in hz if r["theta"] == theta and r["mode"] == mode and r["rho"] == rho)
        ax.plot(range(len(HORIZONS)), [row[f"p_flag_{T}"] for T in HORIZONS], label=name, **style(mode))
    ax.set_xticks(range(len(HORIZONS))); ax.set_xticklabels(HORIZONS)
    ax.set_xlabel(f"Horizon T (rounds), θ = {theta}"); ax.set_ylabel("P(flagged within T rounds)")
for ax, tag in zip(axs.ravel(), "abcdefgh"):
    ax.set_ylim(-.03, 1.03); ax.set_title(f"({tag})", loc="left", fontsize=9, fontweight="bold")
axs[2, 2].axis("off")
axs[2, 2].legend(*axs[0, 0].get_legend_handles_labels(), title="Scenario (all panels)", fontsize=6.5, title_fontsize=7, loc="center")
plt.tight_layout(); plt.savefig("figures/fig4_sensitivity.png"); plt.close()

# ---- Fig 5: baselines
rows = S["exp5"]["rows"]; schemes = []
for r in rows:
    if r["scheme"] not in schemes: schemes.append(r["scheme"])
short = {s: s.split(" ")[0] + " " + " ".join(s.split(" ")[1:3]) for s in schemes}
fig, axs = plt.subplots(1, 2, figsize=(9.6, 3.6)); w = .27
for j, rho in enumerate((0.3, 0.6, 1.0)):
    rr = [next(r for r in rows if r["scheme"] == s and r["rho"] == rho) for s in schemes]; x = np.arange(len(schemes)) + (j - 1) * w
    axs[0].bar(x, [r["false_pass_rate"] for r in rr], w, label=f"ρ = {rho}")
    axs[1].bar(x, [r["p_flag"] for r in rr], w, yerr=[[r["p_flag"] - r["ci_lo"] for r in rr], [r["ci_hi"] - r["p_flag"] for r in rr]], capsize=2, label=f"ρ = {rho}")
for ax, yl in zip(axs, ("Accepted false-pass rate (collusion rounds)", "P(colluder flagged within 60 rounds)")):
    ax.set_xticks(np.arange(len(schemes))); ax.set_xticklabels([s.split(" ")[0] for s in schemes]); ax.set_ylabel(yl); ax.set_xlabel("Scheme (see Table 4)")
axs[0].legend(fontsize=7)
plt.tight_layout(); plt.savefig("figures/fig5_baseline.png"); plt.close()
print("figures written")
