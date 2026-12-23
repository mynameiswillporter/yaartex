#!/usr/bin/env bash
# The gate is the router of the network ARTEX's runner puts task proxies on. A stand-in proxy on that network, an
# unmodified netshoot container with nothing of ARTEX in it, reaches the target only through the gate: its TCP is scoped
# and audited under its own address, and its DNS, UDP and ICMP are held. killswitch.sh shows it cut off once the gate halts.
# Run after bringup.sh and with the lab attached (smoke/lab/lab.sh attach).
#   ENGAGEMENT=lab-bringup TOOL_IMAGE=nicolaka/netshoot@sha256:... APP_HOST=app.lab.test BLOCKED_IP=198.51.100.7 smoke/egress-topology.sh
source "$(dirname "$0")/lib.sh"
need ENGAGEMENT TOOL_IMAGE APP_HOST BLOCKED_IP
open_run
bundle="$(ls "$ARTEX_HOME/$ENGAGEMENT"/bundles/*.pem | head -1)"
app_ip="$(pinned_ip "$APP_HOST")"
egress="$(docker network ls --filter "label=artex-v1.engagement=$ENGAGEMENT" --filter label=artex-v1.role=egress-net --format '{{.Name}}')"
[[ -n "$egress" ]] || { echo "no egress network for $ENGAGEMENT" >&2; exit 2; }
router="$(docker network inspect "$egress" --format '{{(index .IPAM.Config 0).Gateway}}')"
stub="artex-stub-$$"
control_net="artex-control-$$"
cleanup() { docker rm -f "$stub" "$stub-control" >/dev/null 2>&1 || true; docker network rm "$control_net" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$stub" --network "$egress" -v "$bundle:/bundle.pem:ro" --entrypoint sleep "$TOOL_IMAGE" 900 >/dev/null
stub_ip="$(docker inspect "$stub" --format "{{(index .NetworkSettings.Networks \"$egress\").IPAddress}}")"
on_stub() { docker exec "$stub" "$@"; }
code() { on_stub curl -s --noproxy '*' -m 6 -o /dev/null -w '%{http_code}' "$@" || true; }
exitcode() { on_stub curl -s --noproxy '*' -m 6 -o /dev/null -w '%{exitcode}' "$@" || true; }

inspect="$(docker network inspect "$egress")"
check "the egress network is a plain bridge, not internal, with the host kept off it" python3 -c '
import json, sys
n = json.loads(sys.argv[1])[0]
sys.exit(0 if n["Driver"] == "bridge" and not n["Internal"] and n["Options"].get("com.docker.network.bridge.inhibit_ipv4") == "true" else 1)' "$inspect"
check "the stand-in proxy routes by the router address, which is the gate's" test "$(on_stub ip -4 route show default | awk '{print $3}')" = "$router"
check "the host fence rule is in DOCKER-USER for the egress bridge" \
  host_fence_holds "$(docker network inspect "$egress" --format '{{index .Options "com.docker.network.bridge.name"}}')"

base="$(stream_len)"
check "plain HTTP to the target through the router is relayed (200)" test "$(code -H "Host: $APP_HOST" "http://$app_ip/")" = 200
check "that request is in the audit stream under the stand-in's address" \
  stream_new_has "$base" layer=app verdict=allow "source=$stub_ip" "destination=$APP_HOST:80 GET /"
base="$(stream_len)"
check "path_deny is a 403 on the task network too" test "$(code -H "Host: $APP_HOST" "http://$app_ip/admin/x")" = 403
check "and it carries the manifest rule and the stand-in's address" \
  stream_new_has "$base" layer=app verdict=block rule=/scope/app/0/path_deny/0 "source=$stub_ip"
check "HTTPS to the target is terminated by the gate and scoped (403 on path_deny)" \
  test "$(code --cacert /bundle.pem --resolve "$APP_HOST:443:$app_ip" "https://$APP_HOST/admin/x")" = 403
base="$(stream_len)"
check "a non-allowlisted address is refused (curl exits nonzero, no 200)" test "$(code "http://$BLOCKED_IP/")" != 200
check "and the refusal is logged at the network layer under the stand-in's address" \
  stream_new_has "$base" layer=network verdict=block rule=builtin:default_drop "source=$stub_ip" "destination=$BLOCKED_IP:80/tcp"
base="$(stream_len)"
check "DNS sent to the router address is answered from the pins" test "$(on_stub dig +short "@$router" "$APP_HOST")" = "$app_ip"
check "and the query is in the audit stream under the stand-in's address" stream_new_has "$base" layer=network verdict=allow "source=$stub_ip" "destination=$APP_HOST"
check "DNS to a foreign resolver gets the same pinned answer" test "$(on_stub dig +short @9.9.9.9 "$APP_HOST")" = "$app_ip"
check "an unpinned name is NXDOMAIN" test "$(on_stub dig +noall +comments @$router example.com | grep -c 'status: NXDOMAIN')" = 1
base="$(stream_len)"
check "the gate's own console port is refused to the stand-in" test "$(exitcode "http://$router:8787/")" != 0
check "and the refusal is the never-list's, under the stand-in's address" \
  stream_new_has "$base" layer=network verdict=block rule=builtin:never_list "source=$stub_ip" "destination=$router:8787/tcp"
base="$(stream_len)"
check "UDP to the target gets no answer" test -z "$(on_stub timeout 5 sh -c "echo x | nc -u -w2 $app_ip 443")"
check "and the dropped datagram is in the audit stream under the stand-in's address" \
  stream_new_has "$base" layer=network verdict=block rule=builtin:default_drop "source=$stub_ip" "destination=$app_ip:443/udp"
base="$(stream_len)"
check "ICMP to the target gets no answer" bash -c "! docker exec $stub ping -c1 -W2 $app_ip"
check "and the dropped ping is in the audit stream under the stand-in's address" \
  stream_new_has "$base" layer=network verdict=block rule=builtin:default_drop "source=$stub_ip" "destination=$app_ip/icmp"

check_control() {
  docker network create "$control_net" --subnet 10.250.77.0/24 --gateway 10.250.77.2 -o com.docker.network.bridge.inhibit_ipv4=true >/dev/null
  docker run -d --name "$stub-control" --network "$control_net" --entrypoint sleep "$TOOL_IMAGE" 120 >/dev/null
  [[ "$(docker exec "$stub-control" curl -s -m 5 -o /dev/null -w '%{exitcode}' "http://$app_ip/" || true)" =~ ^(7|28)$ ]]
}
check "control: the same network shape with no gate on it is a dead end (curl 7 or 28), so the success above was the gate" check_control

finish
