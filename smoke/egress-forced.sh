#!/usr/bin/env bash
# The nft redirect really forces egress through the proxy: from inside the gate namespace, with no proxy settings,
# path/method scope applies over HTTPS, a non-allowlisted address is dropped and logged, and port-53 traffic to any
# resolver is answered from the pins. Run `artex provision` first.
#   ENGAGEMENT=acme-2026-12 TOOL_IMAGE=nicolaka/netshoot@sha256:... APP_HOST=app.acme.test BLOCKED_IP=198.51.100.7 smoke/egress-forced.sh
source "$(dirname "$0")/lib.sh"
need ENGAGEMENT TOOL_IMAGE APP_HOST BLOCKED_IP
open_run
bundle="$(ls "$ARTEX_HOME/$ENGAGEMENT"/bundles/*.pem | head -1)"

tool() { docker run --rm --network "container:$(compose ps -q gate)" -v "$bundle:/bundle.pem:ro" --entrypoint sh "$TOOL_IMAGE" -c "$1"; }
status() { tool "curl -s --noproxy '*' --cacert /bundle.pem -o /dev/null -w '%{http_code}' $*"; }
bare_exit() { docker run --rm --network "container:$(compose ps -q gate)" --entrypoint sh "$TOOL_IMAGE" -c "curl -s --noproxy '*' -o /dev/null -w '%{exitcode}' $*" || true; }

check "an allowed HTTPS path is relayed to the target" test "$(status "https://$APP_HOST/")" = 200
base="$(stream_len)"
check "path_deny is a 403 over HTTPS" test "$(status "https://$APP_HOST/admin/x")" = 403
check "the path block was logged with its manifest rule and destination" \
  stream_new_has "$base" layer=app verdict=block rule=/scope/app/0/path_deny/0 "destination=$APP_HOST:443 GET /admin/x"
check "an encoded traversal into path_deny is a 403" test "$(status "--path-as-is https://$APP_HOST/%2e%2e/admin/x")" = 403
base="$(stream_len)"
check "method_deny is a 403 over HTTPS" test "$(status "-X DELETE https://$APP_HOST/api/x")" = 403
check "the method block was logged with its manifest rule and destination" \
  stream_new_has "$base" layer=app verdict=block rule=/scope/app/0/method_deny/0 "destination=$APP_HOST:443 DELETE /api/x"
check "a client that does not trust the engagement CA fails certificate verification (curl 60)" \
  test "$(bare_exit "https://$APP_HOST/")" = 60
base="$(stream_len)"
check "a non-allowlisted address times out on a silent drop (curl 28)" test "$(bare_exit "-m 5 http://$BLOCKED_IP/")" = 28
check "the blocked address was logged at the network layer with its destination" \
  stream_new_has "$base" layer=network verdict=block rule=builtin:default_drop "destination=$BLOCKED_IP:80/tcp"
check "DNS to a foreign resolver is answered from the pins" test -n "$(tool "dig +short @9.9.9.9 $APP_HOST")"
check "an unpinned name is NXDOMAIN" test "$(tool "dig +noall +comments @1.1.1.1 example.com" | grep -c 'status: NXDOMAIN')" = 1
finish
