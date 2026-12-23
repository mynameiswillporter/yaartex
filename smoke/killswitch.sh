#!/usr/bin/env bash
# The kill switch: after `artex stop` the gate has exited with deny-all loaded, nothing is sent to the app host, and the
# run is closed. The gate's namespace outlives it because Postgres still holds it, so the checks join Postgres's namespace.
#   ENGAGEMENT=... TOOL_IMAGE=... APP_HOST=... smoke/killswitch.sh
source "$(dirname "$0")/lib.sh"
need ENGAGEMENT TOOL_IMAGE APP_HOST
open_run
check "ARTEX is running before the kill" start_artex
check "the deny-all file the gate loads turns a reachable app host into a silent drop (curl 0, then 28)" \
  deny_all_drops "$ARTEX_HOME/$ENGAGEMENT/config/deny-all.nft"
"$ARTEX" stop "$ENGAGEMENT"
pg_net=(--network "container:$(compose ps -q postgres)")
app_ip="$(pinned_ip "$APP_HOST")"
check "ARTEX has exited, having run" test "$(compose ps -a artex --format '{{.State}}')" = exited
check "the gate exited cleanly" test "$(compose ps -a gate --format '{{.ExitCode}}')" = 0
check "the namespace holds the deny-all table and no redirect" bash -c \
  "rules=\$(docker run --rm --cap-add NET_ADMIN ${pg_net[*]} --entrypoint nft $TOOL_IMAGE list table inet artex) \
   && grep -q 'policy drop' <<<\"\$rules\" && ! grep -q redirect <<<\"\$rules\""
check "nothing is sent to the app host: the namespace has no interface left to send on, or the packet is dropped (curl 28, not 7)" bash -c \
  "links=\$(docker run --rm ${pg_net[*]} --entrypoint ip $TOOL_IMAGE -o link | grep -vc ' lo:'); \
   rc=\$(docker run --rm ${pg_net[*]} --entrypoint curl $TOOL_IMAGE -s -m 5 -o /dev/null -w '%{exitcode}' http://$app_ip/ || true); \
   [[ \$links == 0 && \$rc == 7 || \$rc == 28 ]]"
check "the run was closed with operator_stop" grep -q '"quiescence_reason":"operator_stop"' "$ARTEX_HOME/$ENGAGEMENT/audit/stream.jsonl"
finish
