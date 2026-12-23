#!/usr/bin/env bash
# The host-side DOCKER-USER rule closes the one leak the gate cannot: a task proxy that gained NET_ADMIN addresses its
# frames to the egress bridge's own MAC, so the daemon host's stack forwards them past the gate. Whether it does depends
# on the host's rp_filter, so the control sets it to 0 and counts the packets that survive DOCKER-USER: with the fence none
# do, and without it the hostile frames are forwarded. Nothing needs to answer, so the target is a TEST-NET address.
# Run after bringup.sh.
#   ENGAGEMENT=lab-bringup TOOL_IMAGE=... smoke/host-fence.sh
source "$(dirname "$0")/lib.sh"
need ENGAGEMENT TOOL_IMAGE
nowhere=192.0.2.1
egress="$(docker network ls --filter "label=artex-v1.engagement=$ENGAGEMENT" --filter label=artex-v1.role=egress-net --format '{{.Name}}')"
bridge="$(docker network inspect "$egress" --format '{{index .Options "com.docker.network.bridge.name"}}')"
rule=(DOCKER-USER -i "$bridge" -m comment --comment "artex-$ENGAGEMENT" -j DROP)
counter=(FORWARD -i "$bridge" -m comment --comment "artex-$ENGAGEMENT-count")
daemon_ns() {
  if docker info --format '{{json .SecurityOptions}}' | grep -q rootless; then
    nsenter -t "$(cat "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/dockerd-rootless/child_pid")" -U -n --preserve-credentials "$@"
  else
    "$@"
  fi
}
mac="$(daemon_ns ip -j link show "$bridge" | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["address"])')"
rp() { daemon_ns cat "/proc/sys/net/ipv4/conf/$1/rp_filter"; }
set_rp() { daemon_ns sh -c "echo $1 > /proc/sys/net/ipv4/conf/all/rp_filter; echo $1 > /proc/sys/net/ipv4/conf/$bridge/rp_filter"; }
survivors() { host_iptables -L FORWARD -v -n -x --line-numbers | awk -v c="artex-$ENGAGEMENT-count" '$0 ~ c {print $2}'; }
hostile() {
  docker run --rm --network "$egress" --cap-add NET_ADMIN --sysctl net.ipv4.conf.all.rp_filter=0 --entrypoint sh "$TOOL_IMAGE" -c "
    ip route replace $nowhere/32 dev eth0
    ip neigh replace $nowhere lladdr $mac dev eth0 nud permanent
    for i in 1 2 3; do curl -s --noproxy '*' -m 2 -o /dev/null http://$nowhere/; done" >/dev/null 2>&1 || true
}
restore() {
  host_iptables -C "${rule[@]}" 2>/dev/null || host_iptables -I "${rule[@]}"
  host_iptables -D "${counter[@]}" 2>/dev/null || true
  set_rp "${was_all:-2}" 2>/dev/null || true
}
was_all="$(rp all)"
trap restore EXIT
set_rp 0
host_iptables -I FORWARD 2 "${counter[@]:1}"

check "the fence rule is present" host_fence_holds "$bridge"
hostile
check "with the fence, a proxy holding NET_ADMIN gets no frame past DOCKER-USER, with the host's rp_filter at 0" test "$(survivors)" = 0
host_iptables -D "${rule[@]}"
hostile
check "control: without the fence the same frames are forwarded by the host, so the leak is real" bash -c '[[ "$(cat)" -gt 0 ]]' <<<"$(survivors)"
restore
check "the fence is back" host_fence_holds "$bridge"
check "and the host's rp_filter is as it was" test "$(rp all)" = "$was_all"
finish
