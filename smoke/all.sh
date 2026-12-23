#!/usr/bin/env bash
# Every infra gate, in dependency order. Needs the env documented at the top of each script.
set -euo pipefail
cd "$(dirname "$0")"
for s in bringup egress-forced ca-trust killswitch; do echo "### $s"; ./$s.sh; done
