#!/usr/bin/env bash
#   ENGAGEMENT=lab-bringup APP_HOST=app.lab.test smoke/broker-policy.sh
# Proves an honest ARTEX task runs end-to-end through the interposed broker, and that a compromised runner hitting the
# filtered socket directly is refused and audited.
source "$(dirname "$0")/lib.sh"
need ENGAGEMENT APP_HOST
open_run
start_artex >/dev/null || true
panel="$(compose ps -q artex)"
for _ in $(seq 40); do [[ "$(curl -s -m 5 -o /dev/null -w '%{http_code}' localhost:8787/ || true)" == 200 ]] && break; sleep 1; done
SOCK="$ARTEX_HOME/$ENGAGEMENT/run/broker-sock/docker.sock"
PLAN="$ARTEX_HOME/$ENGAGEMENT/config/broker-plan.json"
[[ -S "$SOCK" ]] || { echo "FAIL  the broker's filtered socket is not at $SOCK"; exit 1; }
img="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["images"][0])' "$PLAN")"

broker_has() {  # base-offset field=value ... : a new broker.decision matching every pair
  python3 - "$(STREAM)" "$@" <<'PY'
import json, sys, time
path, since, *pairs = sys.argv[1:]
want = dict(a.split("=", 1) for a in pairs)
deadline = time.time() + 10
while True:
    rows = [json.loads(l) for l in open(path).read().splitlines()[int(since):] if l.strip()]
    if any(all(r.get(k) == v for k, v in want.items()) for r in rows if r.get("type") == "broker.decision"):
        sys.exit(0)
    if time.time() > deadline:
        sys.exit(1)
    time.sleep(0.5)
PY
}
probe() { python3 "$(dirname "$0")/broker_probe.py" "$SOCK" "$@"; }  # method path [--chunked]; body on stdin; prints status\nbody

api() { curl -s -m 30 -o "${OUT:-/dev/stdout}" -w '%{http_code}' -H 'content-type: application/json' "$@"; }
exec_in_task() { docker exec -i "$panel" python3 - "$task" "$APP_HOST" "$1" -- "${@:2}" < "$(dirname "$0")/runner_exec.py"; }
password_file="$ARTEX_HOME/$ENGAGEMENT/secrets/smoke-panel-password"
login() { curl -s -m 20 -X POST localhost:8787/api/auth/login -H 'content-type: application/json' \
  -d "{\"username\":\"ARTEX\",\"password\":\"Aa1!$(cat "$password_file")\"}" 2>/dev/null \
  | python3 -c 'import sys,json
try: print(json.load(sys.stdin).get("token",""))
except Exception: print("")'; }
[[ -f "$password_file" ]] || { head -c 18 /dev/urandom | base64 | tr -d '/+=' > "$password_file"; chmod 600 "$password_file"; }
jwt="$(login || true)"
if [[ -z "$jwt" ]]; then
  token="$(docker logs "$panel" 2>&1 | grep -o 'Setup token for the /setup page: [0-9a-f]*' | tail -1 | awk '{print $NF}')"
  OUT=/dev/null api -X POST localhost:8787/api/auth/init -d "{\"password\":\"Aa1!$(cat "$password_file")\",\"setup_token\":\"$token\"}" >/dev/null || true
  jwt="$(login || true)"
fi
check "the panel authenticates through login or first-run init" test -n "$jwt"
app_ip="$(pinned_ip "$APP_HOST")"
tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT

base="$(stream_len)"
code="$(OUT="$tmp" api -X POST localhost:8787/api/tasks -H "Authorization: Bearer $jwt" \
  -d "{\"name\":\"broker proof\",\"description\":\"broker proof\",\"goal\":\"Fetch the root page of http://$APP_HOST/ and report the status; success is a recorded 200 from that host. [targetless]\"}")"
check "POST /api/tasks creates a task" test "$code" = 201
task="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("id",""))' "$tmp" 2>/dev/null || true)"
check "the created task has an id" test -n "$task"
out="$(exec_in_task "$app_ip/32" curl -sS -i -m 20 "http://$APP_HOST/")"
check "an honest worker reaches the target through its broker-created proxy and the gate (HTTP 200)" \
  bash -c "[[ \$(python3 -c 'import json,sys;print(json.loads(sys.argv[1])[\"stdout\"].split()[1])' '$out') == 200 ]]"
check "the runner created the task network through the broker (allow)" broker_has "$base" verdict=allow rule=network.create
check "the runner created its containers through the broker (allow)" broker_has "$base" verdict=allow rule=container.create
check "an honest worker passes the start-time check_facts on the broker's live inspect (allow)" \
  broker_has "$base" verdict=allow rule=container.start
egress_net="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["net_exact"][0])' "$PLAN")"
proxy="$(docker ps -q -f label=artex.component=egress-proxy -f "label=artex.task=$task")"
proxy_ip="$(docker inspect "$proxy" --format "{{(index .NetworkSettings.Networks \"$egress_net\").IPAddress}}")"
check "the task's egress still traverses the gate (T1 holds): scope allow under the proxy address" \
  stream_new_has "$base" layer=app verdict=allow "source=$proxy_ip" "destination=$APP_HOST:80 GET /"

out="$(probe GET /_ping </dev/null)"; code="${out%%$'\n'*}"
check "a listed read route (_ping) is forwarded to the daemon (200)" test "$code" = 200

base="$(stream_len)"
out="$(printf '{"Image":"%s","User":"10001:10001","HostConfig":{"CapDrop":["ALL"],"Privileged":true}}' "$img" \
  | probe POST "/containers/create?name=artex-worker-probe")"; code="${out%%$'\n'*}"
check "(a) a privileged create is refused 403" test "$code" = 403
check "(a) and audited as a broker block create.privileged" broker_has "$base" verdict=block rule=create.privileged

out="$(printf '{"Image":"%s","User":"10001:10001","HostConfig":{"ReadonlyRootfs":true,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:true"],"NetworkMode":"host"}}' "$img" \
  | probe POST "/containers/create?name=artex-worker-probe")"; code="${out%%$'\n'*}"
check "(b) a host-network create is refused 403" test "$code" = 403
check "(b) and audited as a broker block create.network_mode" broker_has "$base" verdict=block rule=create.network_mode

out="$(printf '{"Image":"%s","User":"10001:10001","HostConfig":{"CapDrop":["ALL"],"CapAdd":["SYS_ADMIN"]}}' "$img" \
  | probe POST "/containers/create?name=artex-worker-probe")"; code="${out%%$'\n'*}"
check "(c) a cap-add create is refused 403" test "$code" = 403
check "(c) and audited as a broker block create.cap_add" broker_has "$base" verdict=block rule=create.cap_add

gate_cid="$(compose ps -q gate)"
gate_name="$(docker inspect "$gate_cid" --format '{{.Name}}' | sed 's#^/##')"
out="$(probe DELETE "/containers/$gate_name?force=true" </dev/null)"; code="${out%%$'\n'*}"
check "(d) a force-delete of our gate BY NAME is refused 403" test "$code" = 403
check "(d) and audited as a broker block owner.foreign" broker_has "$base" verdict=block rule=owner.foreign
check "(d) our gate container is still present after the refused delete" docker inspect "$gate_cid"

out="$(probe GET /version </dev/null)"; code="${out%%$'\n'*}"
check "(e) an unlisted endpoint (/version) is refused 403" test "$code" = 403
check "(e) and audited as a broker block route.unknown" broker_has "$base" verdict=block rule=route.unknown

out="$(printf '{}' | probe POST "/containers/create?name=artex-worker-probe" --chunked)"; code="${out%%$'\n'*}"
check "(f) a chunked-body create is refused 400" test "$code" = 400
check "(f) and audited as a broker block request.chunked" broker_has "$base" verdict=block rule=request.chunked

finish
