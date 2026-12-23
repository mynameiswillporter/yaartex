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

# The gate halts on the first network decision it cannot record, and the writer records only inside an open run.
open_run() {
  python3 - "$ARTEX_HOME/$ENGAGEMENT" "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" <<'PY'
import asyncio, json, sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, sys.argv[2])
from audit.client import EventClient
client = EventClient(root / "run/supervisor/audit.sock")
if asyncio.run(client.ping()).event["state"] != "open":
    provision = json.loads((root / "provision.json").read_text())
    asyncio.run(client.open_run(provision["manifest_digest"], provision["image"]))
PY
}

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
