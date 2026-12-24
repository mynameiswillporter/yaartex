#!/usr/bin/env bash
# Shared helpers for the infra smoke scripts. These need a Docker host with nftables and the pinned ARTEX image.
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
in_artex() { compose exec -T "$@"; }

STREAM() { echo "$ARTEX_HOME/$ENGAGEMENT/audit/stream.jsonl"; }
stream_len() { wc -l < "$(STREAM)"; }

stream_new_has() {
  python3 - "$(STREAM)" "$@" <<'PY'
import json, sys, time
path, since, *pairs = sys.argv[1:]
want = dict(a.split("=", 1) for a in pairs)
deadline = time.time() + 10
while True:
    rows = [json.loads(l) for l in open(path).read().splitlines()[int(since):] if l.strip()]
    if any(all(r.get(k) == v for k, v in want.items()) for r in rows if r["type"] == "scope.decision"):
        sys.exit(0)
    if time.time() > deadline:
        sys.exit(1)
    time.sleep(0.5)
PY
}

pinned_ip() { python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['pins'][sys.argv[2]][0])" "$ARTEX_HOME/$ENGAGEMENT/provision.json" "$1"; }

EXPECTED_ARTEX_UID="${EXPECTED_ARTEX_UID:-0}"
EXPECTED_ARTEX_CAPS="${EXPECTED_ARTEX_CAPS:-CHOWN FOWNER SETGID SETUID}"

artex_caps_exact() {
  docker inspect "$(compose ps -aq artex)" --format '{{json .HostConfig}}' | python3 -c '
import json, sys
host = json.load(sys.stdin)
add = sorted(c.removeprefix("CAP_") for c in host["CapAdd"] or [])
sys.exit(0 if host["CapDrop"] == ["ALL"] and add == sorted(sys.argv[1:]) else 1)' $EXPECTED_ARTEX_CAPS
}

deny_all_drops() {
  local file="$1" app_ip nets first c before after
  app_ip="$(pinned_ip "$APP_HOST")"
  nets=($(docker inspect "$(compose ps -q gate)" --format '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}'))
  first="${nets[0]}"
  c="$(docker create --cap-add NET_ADMIN --network "$first" -v "$file:/deny-all.nft:ro" --entrypoint sleep "$TOOL_IMAGE" 120)"
  for n in "${nets[@]:1}"; do docker network connect "$n" "$c"; done
  docker start "$c" >/dev/null
  before="$(docker exec "$c" curl -s -m 5 -o /dev/null -w '%{exitcode}' "http://$app_ip/" || true)"
  docker exec "$c" nft -f /deny-all.nft
  after="$(docker exec "$c" curl -s -m 5 -o /dev/null -w '%{exitcode}' "http://$app_ip/" || true)"
  docker rm -f "$c" >/dev/null
  echo "before=$before after=$after"
  [[ "$before" == 0 && "$after" == 28 ]]
}

start_artex() {
  [[ "$(compose ps -a artex --format '{{.State}}')" == running ]] || compose start artex >/dev/null
  for _ in $(seq 30); do [[ "$(compose ps -a artex --format '{{.State}}')" == running ]] && break; sleep 1; done
  sleep 3
  [[ "$(compose ps -a artex --format '{{.State}}')" == running ]]
}

daemon_ns() {
  if docker info --format '{{json .SecurityOptions}}' | grep -q rootless; then
    nsenter -t "$(cat "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/dockerd-rootless/child_pid")" -U -n --preserve-credentials "$@"
  else
    "$@"
  fi
}
host_iptables() { daemon_ns iptables "$@"; }
host_ip6tables() { daemon_ns ip6tables "$@"; }
host_fence_holds() { host_iptables -S DOCKER-USER | grep -q -- "-i $1 .*-j DROP"; }
# Every rule topology.fence_rules installs: FORWARD and INPUT, under iptables and ip6tables.
host_fence_all_present() {
  local bridge="$1" bin chain
  for bin in host_iptables host_ip6tables; do
    for chain in DOCKER-USER INPUT; do
      "$bin" -S "$chain" | grep -q -- "-i $bridge .*--comment artex-$ENGAGEMENT .*-j DROP" || return 1
    done
  done
}
