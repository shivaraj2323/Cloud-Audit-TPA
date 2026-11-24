"""Run the complete pipeline.  Timing experiments (Exp. 1, 2a, 3) must run alone on the machine.
usage: python run_all.py          (full: ~1 h on a 2.1 GHz single core)
       python run_all.py --quick  (tiny replicate counts, for smoke-testing only; results NOT comparable to the paper)"""
import subprocess, sys, os
quick = "--quick" in sys.argv
os.makedirs("results", exist_ok=True); os.makedirs("figures", exist_ok=True)
R1, R2, TR = (2, 2, 20) if quick else (10, 5, 1000)
steps = [["env_info.py"], ["tests/selftest.py"]]
for bits, reps in ((1024, R1), (2048, R2)):
    steps += [["exp1_taggen.py", "--bits", str(bits), "--reps", str(reps)],
              ["exp2a_audit_round.py", "--bits", str(bits), "--reps", str(reps)],
              ["exp3_batch.py", "--bits", str(bits), "--reps", str(reps)]]
steps += [["exp2b_detection.py", "--bits", "1024", "--trials", str(TR)], ["exp4_trust.py", "--runs", "30"],
          ["exp4b_sensitivity.py"], ["exp5_baseline.py"], ["analyze.py"], ["make_charts.py"]]
for s in steps:
    print("\n=== running", " ".join(s), flush=True)
    if subprocess.run([sys.executable] + s).returncode != 0:
        sys.exit(f"FAILED: {' '.join(s)}")
print("\nDone. Raw results: results/*.json   Summary: results/summary.json   Figures: figures/*.png")
