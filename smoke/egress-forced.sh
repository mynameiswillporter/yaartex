#!/usr/bin/env bash
# The nft redirect really forces egress through the proxy: from inside the gate namespace, with no proxy settings,
# path/method scope applies over HTTPS, a non-allowlisted address is dropped and logged, and port-53 traffic to any
# resolver is answered from the pins. Run `artex provision` first.
#   ENGAGEMENT=acme-2026-12 TOOL_IMAGE=nicolaka/netshoot@sha256:... APP_HOST=app.acme.test BLOCKED_IP=198.51.100.7 smoke/egress-forced.sh
source "$(dirname "$0")/lib.sh"
need ENGAGEMENT TOOL_IMAGE APP_HOST BLOCKED_IP
bundle="$(ls "$ARTEX_HOME/$ENGAGEMENT"/bundles/*.pem | head -1)"

tool() { docker run --rm --network "container:$(compose ps -q gate)" -v "$bundle:/bundle.pem:ro" --entrypoint sh "$TOOL_IMAGE" -c "$1"; }
status() { tool "curl -s --noproxy '*' --cacert /bundle.pem -o /dev/null -w '%{http_code}' $*"; }

check "an allowed HTTPS path is relayed" test "$(status "https://$APP_HOST/")" != 000
check "path_deny is a 403 over HTTPS" test "$(status "https://$APP_HOST/admin/x")" = 403
check "an encoded traversal into path_deny is a 403" test "$(status "--path-as-is https://$APP_HOST/%2e%2e/admin/x")" = 403
check "method_deny is a 403 over HTTPS" test "$(status "-X DELETE https://$APP_HOST/api/x")" = 403
check "a client that does not trust the engagement CA cannot talk to the app host" \
  bash -c "! docker run --rm --network container:$(compose ps -q gate) --entrypoint sh $TOOL_IMAGE -c \"curl -s --noproxy '*' https://$APP_HOST/\""
check "a non-allowlisted address is unreachable" \
  bash -c "! docker run --rm --network container:$(compose ps -q gate) --entrypoint sh $TOOL_IMAGE -c 'curl -s -m 5 http://$BLOCKED_IP/'"
check "DNS to a foreign resolver is answered from the pins" test -n "$(tool "dig +short @9.9.9.9 $APP_HOST")"
check "an unpinned name does not resolve" test -z "$(tool "dig +short @1.1.1.1 example.com")"
sleep 3
check "the blocked address was logged at the network layer" stream_has layer=network verdict=block rule=builtin:default_drop
check "the path block was logged with its manifest rule" stream_has layer=app verdict=block rule=/scope/app/0/path_deny/0
check "the method block was logged with its manifest rule" stream_has layer=app verdict=block rule=/scope/app/0/method_deny/0
finish
