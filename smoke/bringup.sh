#!/usr/bin/env bash
# Full compose bring-up: provision, healthy gate, the loaded ruleset is the rendered one, rerun is a no-op, teardown cleans.
#   MANIFEST=engagements/lab.yaml ARTEX_IMAGE_REPO=registry.internal/artex LLM_KEY_FILE=/run/secrets/llm.key smoke/bringup.sh
source "$(dirname "$0")/lib.sh"
need MANIFEST LLM_KEY_FILE
ENGAGEMENT="$(python3 -c "import sys;sys.path.insert(0,'$(dirname "$0")/..');from manifest.load import load;print(load('$MANIFEST').engagement_id)")"
repo=(); [[ -n "${ARTEX_IMAGE_REPO:-}" ]] && repo=(--image-repo "$ARTEX_IMAGE_REPO")

"$ARTEX" provision "$MANIFEST" "${repo[@]}" --secret "llm_api_key=@$LLM_KEY_FILE" | tee /tmp/artex-bringup.out
check "first provision converged" grep -q '^provisioned' /tmp/artex-bringup.out
check "gate is healthy" test "$(compose ps gate --format '{{.Health}}')" = healthy
check "audit writer is healthy" test "$(compose ps audit-writer --format '{{.Health}}')" = healthy
check "ARTEX is created but not started" test "$(compose ps -a artex --format '{{.State}}')" = created
check "the loaded ruleset has the redirect and default drop" \
  bash -c "docker exec $(compose ps -q gate) nft list table inet artex | grep -q 'redirect to :15001' && docker exec $(compose ps -q gate) nft list table inet artex | grep -q 'builtin:default_drop'"
check "ARTEX drops ALL capabilities and adds back exactly $EXPECTED_ARTEX_CAPS" artex_caps_exact
pg_image="$(docker inspect "$(compose ps -q postgres)" --format '{{.Config.Image}}')"
for role in artex_admin artex_app; do
  out="$(docker run --rm --network "container:$(compose ps -q gate)" --entrypoint psql "$pg_image" -h 127.0.0.1 -w -U "$role" -d artex -c 'select 1' 2>&1 || true)"
  check "Postgres refuses a passwordless login over loopback as $role" grep -q 'no password supplied' <<<"$out"
  out="$(docker exec "$(compose ps -q postgres)" psql -w -U "$role" -d artex -c 'select 1' 2>&1 || true)"
  check "Postgres refuses a passwordless login over its unix socket as $role" grep -q 'no password supplied' <<<"$out"
done
check "rerun is a no-op" bash -c "'$ARTEX' provision '$MANIFEST' ${repo[*]:-} --secret llm_api_key=@$LLM_KEY_FILE | grep -q 'no change'"
finish
