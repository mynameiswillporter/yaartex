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

# --- S1: a percent-encoded traversal cannot smuggle one route's path past another route's policy ---
base="$(stream_len)"
out="$(probe GET "/networks/artex-x-task-%2f..%2f..%2fversion" </dev/null)"; code="${out%%$'\n'*}"
check "(g) traversal GET that decodes to /version is refused 403" test "$code" = 403
check "(g) and audited as a route.unknown block, not a sibling network.inspect allow" \
  broker_has "$base" verdict=block rule=route.unknown

base="$(stream_len)"
out="$(probe GET "/networks/x%2f..%2f..%2fcontainers%2f$gate_name%2fjson" </dev/null)"
code="${out%%$'\n'*}"; body="${out#*$'\n'}"
check "(h) traversal GET to an unowned container inspect is refused 403" test "$code" = 403
check "(h) and audited as owner.foreign (the correct ownership rule)" broker_has "$base" verdict=block rule=owner.foreign
check "(h) the foreign inspect body (its env) never reached the runner" bash -c "[[ '$body' == *broker* && '$body' != *Config* ]]"

base="$(stream_len)"
out="$(probe DELETE "/networks/x%2f..%2f..%2fcontainers%2f$gate_name" </dev/null)"; code="${out%%$'\n'*}"
check "(i) traversal DELETE of an unowned sibling container is refused 403" test "$code" = 403
check "(i) and audited as owner.foreign" broker_has "$base" verdict=block rule=owner.foreign
check "(i) the gate container survives the refused traversal delete" docker inspect "$gate_cid"

base="$(stream_len)"
out="$(printf '{"Container":"%s"}' "$(printf 'a%.0s' {1..64})" \
  | probe POST "/networks/x%2f..%2f..%2fnetworks%2fbridge/connect")"; code="${out%%$'\n'*}"
check "(j) traversal connect that decodes to the bridge net is refused 403" test "$code" = 403
check "(j) and audited as network.connect (off-plan network)" broker_has "$base" verdict=block rule=network.connect

# --- S2: bytes past the exec.start framing never ride the hijack unjudged ---
base="$(stream_len)"
code="$(python3 - "$SOCK" "$gate_name" <<'PY'
import asyncio, sys
sock, victim = sys.argv[1], sys.argv[2]
async def main():
    reader, writer = await asyncio.open_unix_connection(sock)
    body = b'{"Detach":false,"Tty":false}'
    first = (f"POST /exec/deadbeefdeadbeef/start HTTP/1.1\r\nHost: docker\r\n"
             f"Connection: Upgrade\r\nUpgrade: tcp\r\nContent-Type: application/json\r\n"
             f"Content-Length: {len(body)}\r\n\r\n").encode() + body
    smuggled = (f"DELETE /containers/{victim}?force=true HTTP/1.1\r\n"
                f"Host: docker\r\nConnection: close\r\n\r\n").encode()
    writer.write(first + smuggled)   # both in one write, exactly the live-proved vector
    await writer.drain()
    raw = await asyncio.wait_for(reader.read(), 10)
    writer.close()
    print(raw.split(b" ")[1].decode() if b" " in raw else "000")
asyncio.run(main())
PY
)"
check "(k) a request pipelined behind the exec.start upgrade is refused 400" test "$code" = 400
check "(k) and audited as request.pipelined" broker_has "$base" verdict=block rule=request.pipelined
check "(k) the smuggled delete never ran: the gate container survives" docker inspect "$gate_cid"

# --- O1: network verbs authorize by ownership, not by name-in-plan ---
base="$(stream_len)"
out="$(probe DELETE "/networks/$egress_net" </dev/null)"; code="${out%%$'\n'*}"
check "(l) deleting the shared egress net BY NAME is refused 403" test "$code" = 403
check "(l) and audited as owner.foreign (it carries no managed-by label)" broker_has "$base" verdict=block rule=owner.foreign
check "(l) the shared egress net survives the refused delete" docker network inspect "$egress_net"

base="$(stream_len)"
gate_full="$(docker inspect "$gate_cid" --format '{{.Id}}')"
out="$(printf '{"Container":"%s"}' "$gate_full" | probe POST "/networks/$egress_net/connect")"; code="${out%%$'\n'*}"
check "(m) connecting an unowned (foreign) container to the egress net is refused 403" test "$code" = 403
check "(m) and audited as owner.foreign" broker_has "$base" verdict=block rule=owner.foreign

# --- F1b: the shared egress net is join-only, never a create-time NetworkMode ---
base="$(stream_len)"
out="$(printf '{"Image":"%s","User":"10001:10001","HostConfig":{"ReadonlyRootfs":true,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:true"],"NetworkMode":"%s"}}' "$img" "$egress_net" \
  | probe POST "/containers/create?name=artex-worker-probe")"; code="${out%%$'\n'*}"
check "(n) a worker create whose NetworkMode is the shared egress net is refused 403 (F1b)" test "$code" = 403
check "(n) and audited as a broker block create.network_shared" broker_has "$base" verdict=block rule=create.network_shared

# --- F1 residual: T1, not the broker, is the egress-net membership boundary. ---
# The broker CANNOT tell a benign egress-proxy from a worker-in-disguise by its runner-set labels, so it will connect a
# forged-proxy container to the shared egress net. This probe builds that container, forces the forged connect THROUGH the
# broker (which allows it), and shows T1's gate still scopes and BLOCKS its egress under its own source address.
TOOL_IMAGE="${TOOL_IMAGE:-nicolaka/netshoot@sha256:7c6d613e96cbd29bc74f2d1d35035eeb2ec5e7b1cfbbc3277bd697bc3db7b40a}"
router="$(docker network inspect "$egress_net" --format '{{(index .IPAM.Config 0).Gateway}}')"
disguise="artex-f1-disguise-$$"
disguise_net="artex-f1-disguise-net-$$"
docker rm -f "$disguise" >/dev/null 2>&1 || true
trap 'rm -f "$tmp"; docker rm -f "$disguise" >/dev/null 2>&1 || true; docker network rm "$disguise_net" >/dev/null 2>&1 || true' EXIT
# A worker-in-disguise, forged with the proxy's managed-by+component labels the broker authorizes on. It starts on an
# internal net with no route out (as ARTEX's per-task net has none), so its only path to the outside is the egress net.
docker network create --internal "$disguise_net" >/dev/null
docker run -d --name "$disguise" --network "$disguise_net" \
  --label artex.managed_by=artex-runner --label artex.component=egress-proxy \
  --entrypoint sleep "$TOOL_IMAGE" 300 >/dev/null
disguise_id="$(docker inspect "$disguise" --format '{{.Id}}')"
base="$(stream_len)"
out="$(printf '{"Container":"%s"}' "$disguise_id" | probe POST "/networks/$egress_net/connect")"; code="${out%%$'\n'*}"
check "(o) the broker CANNOT stop the forged-proxy connect: it allows the worker-in-disguise onto the egress net (200)" \
  test "$code" = 200
check "(o) and audits it as an allow (component+managed-by labels are runner-controlled, so T2 cannot gate membership)" \
  broker_has "$base" verdict=allow rule=network.connect
disguise_ip="$(docker inspect "$disguise" --format "{{(index .NetworkSettings.Networks \"$egress_net\").IPAddress}}")"
check "(o) the broker's connect gave the disguise an interface on the shared egress net (its egress now traverses T1)" \
  test -n "$disguise_ip"
base="$(stream_len)"
docker exec "$disguise" curl -s --noproxy '*' -m 6 -o /dev/null "http://$router:8787/" >/dev/null 2>&1 || true
check "(o) T1 STILL contains it: its off-scope egress is scoped and BLOCKED, logged under its own egress address" \
  stream_new_has "$base" layer=network verdict=block "source=$disguise_ip" "destination=$router:8787/tcp"

finish
