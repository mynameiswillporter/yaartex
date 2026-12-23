#!/usr/bin/env bash
# The highest-risk assumption: stock ARTEX trusts the overlaid bundle. Runs inside the REAL ARTEX image with the same
# bind-mounted bundle and env the compose file gives it, and checks that its own TLS client accepts the proxy's leaf for
# the app host. If ARTEX ships its own cert store or pins certificates, this fails, and scope still holds (the
# handshake fails and is logged as app:tls_intercept_failed) but HTTPS path/method rules are unusable for that build.
#   ENGAGEMENT=... APP_HOST=app.acme.test CHECK_CMD='curl -sS -o /dev/null https://app.acme.test/' smoke/ca-trust.sh
source "$(dirname "$0")/lib.sh"
need ENGAGEMENT APP_HOST
open_run
failed_handshakes() { grep -cE 'tls_intercept_failed|http_malformed' "$ARTEX_HOME/$ENGAGEMENT/audit/stream.jsonl" || true; }
before="$(failed_handshakes)"
CHECK_CMD="${CHECK_CMD:-curl -sS -o /dev/null https://$APP_HOST/ || python3 -c \"import urllib.request;urllib.request.urlopen('https://$APP_HOST/')\"}"
check "ARTEX's TLS client accepts the proxy's leaf for $APP_HOST" \
  compose run --rm --no-deps --entrypoint sh artex -c "$CHECK_CMD"
sleep 2
check "that handshake logged neither app:tls_intercept_failed nor builtin:http_malformed" test "$(failed_handshakes)" = "$before"
finish
