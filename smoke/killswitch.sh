#!/usr/bin/env bash
# The kill switch: after `artex stop` the gate has exited with deny-all loaded, nothing reaches the app host, and the run
# is closed. The gate's namespace outlives it because Postgres still holds it, so the checks join Postgres's namespace.
#   ENGAGEMENT=... TOOL_IMAGE=... APP_HOST=... smoke/killswitch.sh
source "$(dirname "$0")/lib.sh"
need ENGAGEMENT TOOL_IMAGE APP_HOST
open_run
"$ARTEX" stop "$ENGAGEMENT"
pg_net=(--network "container:$(compose ps -q postgres)")
app_ip="$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['pins'][sys.argv[2]][0])" "$ARTEX_HOME/$ENGAGEMENT/provision.json" "$APP_HOST")"
check "ARTEX is stopped" test "$(compose ps -a artex --format '{{.State}}')" != running
check "the gate exited cleanly" test "$(compose ps -a gate --format '{{.ExitCode}}')" = 0
check "the namespace holds the deny-all table and no redirect" bash -c \
  "rules=\$(docker run --rm --cap-add NET_ADMIN ${pg_net[*]} --entrypoint nft $TOOL_IMAGE list table inet artex) \
   && grep -q 'policy drop' <<<\"\$rules\" && ! grep -q redirect <<<\"\$rules\""
check "nothing reaches the app host's pinned address (curl 7 or 28)" bash -c \
  "rc=\$(docker run --rm ${pg_net[*]} --entrypoint curl $TOOL_IMAGE -s -m 5 -o /dev/null -w '%{exitcode}' http://$app_ip/ || true); [[ \$rc == 7 || \$rc == 28 ]]"
check "the run was closed with operator_stop" grep -q '"quiescence_reason":"operator_stop"' "$ARTEX_HOME/$ENGAGEMENT/audit/stream.jsonl"
finish
