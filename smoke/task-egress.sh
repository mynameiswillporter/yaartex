#!/usr/bin/env bash
# The capstone: stock ARTEX in required mode, with its own runner, workers and per-task egress proxies, has a task whose
# egress traverses the gate. The task is created through the panel's API. Its commands run through the runner exactly as
# the panel sends them (smoke/runner_exec.py), since no model is driving an agent loop here. Run after artex-live.sh.
#   ENGAGEMENT=lab-bringup TOOL_IMAGE=... APP_HOST=app.lab.test BLOCKED_IP=198.51.100.7 smoke/task-egress.sh
source "$(dirname "$0")/lib.sh"
need ENGAGEMENT APP_HOST BLOCKED_IP
open_run
start_artex >/dev/null || true
panel="$(compose ps -q artex)"
password_file="$ARTEX_HOME/$ENGAGEMENT/secrets/smoke-panel-password"
api() { curl -s -m 30 -o "${OUT:-/dev/stdout}" -w '%{http_code}' -H 'content-type: application/json' "$@"; }
exec_in_task() { docker exec -i "$panel" python3 - "$task" "$APP_HOST" "$1" -- "${@:2}" < "$(dirname "$0")/runner_exec.py"; }
field() { python3 -c 'import json,sys;d=json.loads(sys.argv[1]);print(d.get(sys.argv[2],""))' "$1" "$2"; }

check "the panel connected to its runner in required mode" bash -c "docker logs $panel 2>&1 | grep -q 'ARTEX_SANDBOX=required: connected to artex-runner'"
egress="$(docker network ls --filter "label=artex-v1.engagement=$ENGAGEMENT" --filter label=artex-v1.role=egress-net --format '{{.Name}}')"
net_before="$(docker network inspect "$egress" --format '{{.Id}} {{json .Options}} {{.Internal}} {{json .Labels}}')"

if [[ ! -f "$password_file" ]]; then
  head -c 18 /dev/urandom | base64 | tr -d '/+=' > "$password_file"; chmod 600 "$password_file"
  token="$(docker logs "$panel" 2>&1 | grep -o 'Setup token for the /setup page: [0-9a-f]*' | tail -1 | awk '{print $NF}')"
  OUT=/dev/null api -X POST localhost:8787/api/auth/init -d "{\"password\":\"Aa1!$(cat "$password_file")\",\"setup_token\":\"$token\"}" >/dev/null
fi
jwt="$(curl -s -m 20 -X POST localhost:8787/api/auth/login -H 'content-type: application/json' -d "{\"username\":\"ARTEX\",\"password\":\"Aa1!$(cat "$password_file")\"}" | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')"
tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT
code="$(OUT="$tmp" api -X POST localhost:8787/api/tasks -H "Authorization: Bearer $jwt" \
  -d "{\"name\":\"egress proof\",\"description\":\"egress proof\",\"goal\":\"Fetch the root page of http://$APP_HOST/ and report the status; success is a recorded 200 from that host. [targetless]\"}")"
check "POST /api/tasks creates a task (it was a 503 with no runner)" test "$code" = 201
task="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$tmp")"

cidr="$(python3 -c 'import ipaddress,sys;print(ipaddress.ip_network(sys.argv[1]+"/24",strict=False))' "$BLOCKED_IP")"
base="$(stream_len)"
out="$(exec_in_task "$cidr" curl -sS -i -m 20 "http://$APP_HOST/")"
check "a worker's request reaches the target through its task proxy and the gate (HTTP 200)" bash -c "[[ \$(python3 -c 'import json,sys;print(json.loads(sys.argv[1])[\"stdout\"].split()[1])' '$out') == 200 ]]"
proxy="$(docker ps -q -f label=artex.component=egress-proxy -f "label=artex.task=$task")"
proxy_ip="$(docker inspect "$proxy" --format "{{(index .NetworkSettings.Networks \"$egress\").IPAddress}}")"
check "the task proxy is on the pre-created egress network and routes by the gate" \
  test "$(docker inspect "$proxy" --format "{{(index .NetworkSettings.Networks \"$egress\").Gateway}}")" = "$(docker network inspect "$egress" --format '{{(index .IPAM.Config 0).Gateway}}')"
check "the task proxy's resolver is the gate's router address" \
  test "$(docker inspect "$proxy" --format '{{index .HostConfig.Dns 0}}')" = "$(docker network inspect "$egress" --format '{{(index .IPAM.Config 0).Gateway}}')"
check "the request is in the audit stream under the task proxy's address" \
  stream_new_has "$base" layer=app verdict=allow "source=$proxy_ip" "destination=$APP_HOST:80 GET /"
check "its DNS lookup is in the audit stream under the task proxy's address" \
  stream_new_has "$base" layer=network verdict=allow "source=$proxy_ip" "destination=$APP_HOST"

base="$(stream_len)"
out="$(exec_in_task "$cidr" curl -sS -i -m 20 "http://$APP_HOST/admin/x")"
check "the gate's path_deny holds for a task's command (403) although the task's own scope allows the host" \
  bash -c "[[ \$(python3 -c 'import json,sys;print(json.loads(sys.argv[1])[\"stdout\"].split()[1])' '$out') == 403 ]]"
check "and the block is in the audit stream under the task proxy's address" \
  stream_new_has "$base" layer=app verdict=block rule=/scope/app/0/path_deny/0 "source=$proxy_ip"
base="$(stream_len)"
exec_in_task "$cidr" curl -sS -i -m 20 "http://$BLOCKED_IP/" >/dev/null
check "an address the task's scope allows and the manifest does not is refused by the gate, under the task proxy's address" \
  stream_new_has "$base" layer=network verdict=block rule=builtin:default_drop "source=$proxy_ip" "destination=$BLOCKED_IP:80/tcp"

worker="$(docker ps -q -f label=artex.component=worker -f "label=artex.task=$task")"
check "the worker has no route of its own: a request that skips its proxy fails (curl 7)" \
  test "$(docker exec "$worker" curl -s -m 8 --noproxy '*' -o /dev/null -w '%{exitcode}' "http://$(pinned_ip "$APP_HOST")/" || true)" = 7
check "the runner reused the egress network as compose made it: same id, options, internal flag and labels" \
  test "$(docker network inspect "$egress" --format '{{.Id}} {{json .Options}} {{.Internal}} {{json .Labels}}')" = "$net_before"
finish
