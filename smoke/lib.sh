#!/usr/bin/env bash
# Shared helpers for the infra smoke scripts. These need a Docker host with nftables and the pinned ARTEX image.
# They were not run where this code was written, so they are unproven until you run them.
set -euo pipefail

ARTEX="${ARTEX:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/artex}"
ARTEX_HOME="${ARTEX_HOME:-$HOME/.artex}"
fails=0

need() { for v in "$@"; do [[ -n "${!v:-}" ]] || { echo "set $v" >&2; exit 2; }; done; }
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; fails=$((fails + 1)); }
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$name"; else fail "$name"; fi; }
finish() { [[ $fails -eq 0 ]] && echo "ALL PASS" || { echo "$fails check(s) failed"; exit 1; }; }

compose() { docker compose -f "$ARTEX_HOME/$ENGAGEMENT/compose.yml" --project-directory "$ARTEX_HOME/$ENGAGEMENT" "$@"; }
# stream_has key=value ... : some scope.decision event carries every given field value.
stream_has() {
  python3 - "$ARTEX_HOME/$ENGAGEMENT/audit/stream.jsonl" "$@" <<'PY'
import json, sys
want = dict(a.split("=", 1) for a in sys.argv[2:])
rows = (json.loads(l) for l in open(sys.argv[1]) if l.strip())
sys.exit(0 if any(all(r.get(k) == v for k, v in want.items()) for r in rows if r["type"] == "scope.decision") else 1)
PY
}
