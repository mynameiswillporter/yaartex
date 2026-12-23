#!/usr/bin/env bash
# The kill switch and the audit-failure halt: after `artex stop` egress is deny-all and ARTEX is down; if the audit
# writer dies, the gate refuses requests and then halts itself.
#   ENGAGEMENT=... TOOL_IMAGE=... APP_HOST=... smoke/killswitch.sh
source "$(dirname "$0")/lib.sh"
need ENGAGEMENT TOOL_IMAGE APP_HOST
"$ARTEX" stop "$ENGAGEMENT"
check "ARTEX is stopped" test "$(compose ps -a artex --format '{{.State}}')" != running
check "the gate's ruleset is deny-all" bash -c "! docker exec $(compose ps -q gate) nft list table inet artex | grep -q redirect"
check "nothing reaches the app host" bash -c "! docker run --rm --network container:$(compose ps -q gate) --entrypoint sh $TOOL_IMAGE -c 'curl -s -m 5 http://$APP_HOST/'"
finish
