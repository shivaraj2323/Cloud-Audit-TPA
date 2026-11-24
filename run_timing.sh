#!/bin/sh
# Timing experiments must run ALONE on the machine (single thread, nothing else running).
set -e
python env_info.py > /dev/null
for B in 1024 2048; do
  if [ "$B" = "1024" ]; then R=10; else R=5; fi
  python exp1_taggen.py --bits $B --reps $R
  python exp2a_audit_round.py --bits $B --reps $R
  python exp3_batch.py --bits $B --reps $R
done
echo TIMING_DONE
