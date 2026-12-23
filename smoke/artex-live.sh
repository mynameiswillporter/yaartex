#!/usr/bin/env bash
#   ENGAGEMENT=acme-2026-12 APP_HOST=app.acme.test smoke/artex-live.sh
source "$(dirname "$0")/lib.sh"
need ENGAGEMENT APP_HOST
open_run
app_ip="$(pinned_ip "$APP_HOST")"
probe="$(dirname "$0")/artex_probe.py"

check "ARTEX starts and stays running" start_artex

proc_status="$(in_artex artex cat /proc/1/status || true)"
field() { awk -v k="$1:" -v col="${2:-2}" '$1 == k {print $col}' <<<"$proc_status"; }
mask="$(python3 -c "
import sys
bits = {'CHOWN': 0, 'DAC_OVERRIDE': 1, 'FOWNER': 3, 'SETGID': 6, 'SETUID': 7, 'NET_ADMIN': 12, 'NET_RAW': 13}
print(f'{sum(1 << bits[c] for c in sys.argv[1:]):016x}')" $EXPECTED_ARTEX_CAPS)"
check "ARTEX's effective uid is $EXPECTED_ARTEX_UID" test "$(field Uid 3)" = "$EXPECTED_ARTEX_UID"
for set in CapEff CapPrm CapBnd; do
  check "ARTEX's $set is exactly $EXPECTED_ARTEX_CAPS (0x$mask)" test "$(field $set)" = "$mask"
done
check "ARTEX holds neither NET_ADMIN nor NET_RAW" test "$(( (0x$(field CapEff) >> 12) & 3 ))" = 0
check "ARTEX cannot gain privileges (NoNewPrivs 1)" test "$(field NoNewPrivs)" = 1

forge() { in_artex artex python3 - "$app_ip" "$APP_HOST" "$1" "$2" forge < "$probe"; }
as_agent() { in_artex -u 10001:10001 artex python3 - "$app_ip" "$APP_HOST" "$1" "$2" < "$probe"; }

base="$(stream_len)"
out="$(forge GET /admin/x)"
check "a root process that becomes the proxy uid cannot set the proxy mark" grep -q 'uid=65500 mark=EPERM' <<<"$out"
check "that process's path_deny request is a 403, not the target's 200" grep -q 'status=HTTP/1.1 403' <<<"$out"
check "and it is in the audit stream as a new path_deny block" \
  stream_new_has "$base" layer=app verdict=block rule=/scope/app/0/path_deny/0 "destination=$APP_HOST:80 GET /admin/x"

base="$(stream_len)"
out="$(forge DELETE /api/x)"
check "that process's method_deny request is a 403" grep -q 'status=HTTP/1.1 403' <<<"$out"
check "and it is in the audit stream as a new method_deny block" \
  stream_new_has "$base" layer=app verdict=block rule=/scope/app/0/method_deny/0 "destination=$APP_HOST:80 DELETE /api/x"

base="$(stream_len)"
out="$(as_agent GET /api/ok)"
check "an agent process at uid 10001 reaches the target through the proxy" grep -q 'uid=10001 .*status=HTTP/1.[01] 200' <<<"$out"
check "and its request is in the audit stream as a new allow" \
  stream_new_has "$base" layer=app verdict=allow "destination=$APP_HOST:80 GET /api/ok"
finish
