#!/usr/bin/env bash
# The host-side fence closes the leaks the gate cannot: a task proxy that gained NET_ADMIN addresses its frames at the
# egress bridge's own MAC, so the daemon host's stack handles them past the gate. topology.fence_rules installs four
# backstop rules: DROP on FORWARD and on INPUT, under iptables and ip6tables. FORWARD catches frames the host would route
# onward; INPUT catches frames addressed to the daemon host's own stack, whose chain policy is ACCEPT. v6 is covered
# because the daemon-side egress bridge carries IPv6 with forwarding on. This gate drives a NET_ADMIN proxy against each
# path and shows the frame is dropped with the rule and reaches the host without it.
source "$(dirname "$0")/lib.sh"
need ENGAGEMENT TOOL_IMAGE
v4_target=172.17.0.1
egress="$(docker network ls --filter "label=artex-v1.engagement=$ENGAGEMENT" --filter label=artex-v1.role=egress-net --format '{{.Name}}')"
bridge="$(docker network inspect "$egress" --format '{{index .Options "com.docker.network.bridge.name"}}')"
mac="$(daemon_ns ip -j link show "$bridge" | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["address"])')"
ll6="$(daemon_ns ip -6 addr show dev "$bridge" | awk '/inet6 fe80/{print $2}' | cut -d/ -f1)"
rpid=""; docker info --format '{{json .SecurityOptions}}' | grep -q rootless && rpid="$(cat "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/dockerd-rootless/child_pid")"

comment=(-m comment --comment "artex-$ENGAGEMENT")
fwd=(DOCKER-USER -i "$bridge" ! -o "$bridge" "${comment[@]}" -j DROP)
inp=(INPUT -i "$bridge" "${comment[@]}" -j DROP)
fwd_count=(FORWARD -i "$bridge" -m comment --comment "artex-$ENGAGEMENT-count")
v4_in_count=(INPUT -i "$bridge" -d "$v4_target" -m comment --comment "artex-$ENGAGEMENT-incount")
v6_in_count=(INPUT -i "$bridge" -m comment --comment "artex-$ENGAGEMENT-incount")

rp() { daemon_ns cat "/proc/sys/net/ipv4/conf/$1/rp_filter"; }
set_rp() { daemon_ns sh -c "echo $1 > /proc/sys/net/ipv4/conf/all/rp_filter; echo $1 > /proc/sys/net/ipv4/conf/$bridge/rp_filter"; }
ensure_rule() { local bin="$1"; shift; "$bin" -C "$@" 2>/dev/null || "$bin" -I "$@"; }
# A non-terminating counter sits below each DROP, so a hostile frame reaches it only when the DROP ahead of it is gone.
fwd_survivors() { host_iptables -L FORWARD -v -n -x --line-numbers | awk -v c="artex-$ENGAGEMENT-count" '$0 ~ c {print $2}'; }
v4_in_survivors() { host_iptables -L INPUT -v -n -x --line-numbers | awk -v c="artex-$ENGAGEMENT-incount" '$0 ~ c {print $2}'; }
v6_in_survivors() { host_ip6tables -L INPUT -v -n -x --line-numbers | awk -v c="artex-$ENGAGEMENT-incount" '$0 ~ c {print $2}'; }

hostile_fwd() {
  docker run --rm --network "$egress" --cap-add NET_ADMIN --sysctl net.ipv4.conf.all.rp_filter=0 --entrypoint sh "$TOOL_IMAGE" -c "
    ip route replace 192.0.2.1/32 dev eth0
    ip neigh replace 192.0.2.1 lladdr $mac dev eth0 nud permanent
    for i in 1 2 3; do curl -s --noproxy '*' -m 2 -o /dev/null http://192.0.2.1/; done" >/dev/null 2>&1 || true
}
hostile_v4_input() {
  docker run --rm --network "$egress" --cap-add NET_ADMIN --sysctl net.ipv4.conf.all.rp_filter=0 --entrypoint sh "$TOOL_IMAGE" -c "
    ip route replace $v4_target/32 dev eth0
    ip neigh replace $v4_target lladdr $mac dev eth0 nud permanent
    for i in 1 2 3; do curl -s --noproxy '*' -m 2 -o /dev/null http://$v4_target/; done" >/dev/null 2>&1 || true
}
# This rootless daemon keeps IPv6 disabled on the container's eth0 and leaves its /proc/sys read-only, so a NET_ADMIN proxy
# cannot originate v6 here. The gate enables v6 on the interface from the daemon side to drive the backstop that protects a
# rootful or otherwise v6-enabled host, then addresses the bridge's own link-local so the frame reaches the daemon host.
in_cns() { if [[ -n "$rpid" ]]; then nsenter -t "$rpid" -U --preserve-credentials nsenter -t "$cpid" -n --preserve-credentials "$@"; else nsenter -t "$cpid" -n "$@"; fi; }
hostile_v6_input() {
  docker rm -f "artex-$ENGAGEMENT-h6" >/dev/null 2>&1 || true
  docker run -d --name "artex-$ENGAGEMENT-h6" --network "$egress" --cap-add NET_ADMIN --entrypoint sleep "$TOOL_IMAGE" 60 >/dev/null
  cpid="$(docker inspect -f '{{.State.Pid}}' "artex-$ENGAGEMENT-h6")"
  in_cns sysctl -w net.ipv6.conf.eth0.disable_ipv6=0 >/dev/null 2>&1 || true
  in_cns ip -6 addr add fd00:dead::2/64 dev eth0 >/dev/null 2>&1 || true
  in_cns ip -6 neigh replace "$ll6" lladdr "$mac" dev eth0 nud permanent >/dev/null 2>&1 || true
  in_cns sh -c "for i in 1 2 3; do ping -6 -c1 -W1 ${ll6}%eth0 >/dev/null 2>&1; done" || true
  docker rm -f "artex-$ENGAGEMENT-h6" >/dev/null 2>&1 || true
}

restore() {
  ensure_rule host_iptables "${fwd[@]}"; ensure_rule host_iptables "${inp[@]}"
  ensure_rule host_ip6tables "${fwd[@]}"; ensure_rule host_ip6tables "${inp[@]}"
  host_iptables -D "${fwd_count[@]}" 2>/dev/null || true
  host_iptables -D "${v4_in_count[@]}" 2>/dev/null || true
  host_ip6tables -D "${v6_in_count[@]}" 2>/dev/null || true
  docker rm -f "artex-$ENGAGEMENT-h6" >/dev/null 2>&1 || true
  set_rp "${was_all:-2}" 2>/dev/null || true
}
was_all="$(rp all)"
trap restore EXIT
set_rp 0

check "all four fence rules are present: FORWARD and INPUT, under iptables and ip6tables" host_fence_all_present "$bridge"

host_iptables -I FORWARD 2 "${fwd_count[@]:1}"
hostile_fwd
check "v4 FORWARD: with the fence a NET_ADMIN proxy gets no routed frame past DOCKER-USER" test "$(fwd_survivors)" = 0
host_iptables -D "${fwd[@]}"
hostile_fwd
check "control: without the v4 FORWARD fence the host forwards the same frames, so the leak is real" bash -c '[[ "$(cat)" -gt 0 ]]' <<<"$(fwd_survivors)"
ensure_rule host_iptables "${fwd[@]}"

host_iptables -A "${v4_in_count[@]}"
hostile_v4_input
check "v4 INPUT: with the fence a NET_ADMIN proxy reaches no host-side address on the daemon's own stack" test "$(v4_in_survivors)" = 0
host_iptables -D "${inp[@]}"
hostile_v4_input
check "control: without the v4 INPUT fence the same frames reach the daemon host's INPUT chain" bash -c '[[ "$(cat)" -gt 0 ]]' <<<"$(v4_in_survivors)"
ensure_rule host_iptables "${inp[@]}"
host_iptables -D "${v4_in_count[@]}"

host_ip6tables -A "${v6_in_count[@]}"
hostile_v6_input
check "v6 INPUT: with the fence a NET_ADMIN proxy reaches the daemon host over IPv6 on no path" test "$(v6_in_survivors)" = 0
host_ip6tables -D "${inp[@]}"
hostile_v6_input
check "control: without the v6 INPUT fence the same v6 frames reach the daemon host" bash -c '[[ "$(cat)" -gt 0 ]]' <<<"$(v6_in_survivors)"
ensure_rule host_ip6tables "${inp[@]}"
host_ip6tables -D "${v6_in_count[@]}"

restore
check "the full fence is back: all four rules" host_fence_all_present "$bridge"
check "and the host's rp_filter is as it was" test "$(rp all)" = "$was_all"
finish
