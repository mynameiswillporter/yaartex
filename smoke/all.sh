#!/usr/bin/env bash
# Every infra gate, in dependency order. Needs the env documented at the top of each script. AFTER_BRINGUP, when set, runs
# once the stack exists and before the gates that send traffic (smoke/lab/lab.sh attach uses it).
set -euo pipefail
cd "$(dirname "$0")"
for s in bringup egress-forced egress-topology host-fence ca-trust artex-live task-egress broker-policy killswitch; do
  echo "### $s"
  ./$s.sh
  if [[ $s == bringup && -n "${AFTER_BRINGUP:-}" ]]; then $AFTER_BRINGUP; fi
done
