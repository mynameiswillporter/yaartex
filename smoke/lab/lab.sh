#!/usr/bin/env bash
# A throwaway target for the smoke gates, with nothing outside the Docker host involved. `up` makes an internal Docker
# network (198.51.100.0/24, RFC 5737, no route out), a CA of its own, and three servers: app.lab.test at .10 (HTTP and
# HTTPS), a non-allowlisted server at .7, and a stand-in LLM endpoint at .20. `attach` joins a provisioned gate to that
# network. `env` prints the variables smoke/all.sh needs.
#   ARTEX_IMAGE=sha256:... smoke/lab/lab.sh up
#   eval "$(smoke/lab/lab.sh env)"; "$ARTEX" provision "$MANIFEST" --secret llm_api_key=@"$LLM_KEY_FILE"
#   AFTER_BRINGUP="$PWD/smoke/lab/lab.sh attach" smoke/all.sh; smoke/lab/lab.sh down
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARTEX_HOME="${ARTEX_HOME:-$HOME/.artex}"
LAB_DIR="${LAB_DIR:-$ARTEX_HOME/.lab}"
NET=artex-lab-target
SERVERS=("app 198.51.100.10" "blocked 198.51.100.7" "llm 198.51.100.20")
TOOL_IMAGE_REF="${TOOL_IMAGE:-nicolaka/netshoot@sha256:7c6d613e96cbd29bc74f2d1d35035eeb2ec5e7b1cfbbc3277bd697bc3db7b40a}"

certs() {
  mkdir -p "$LAB_DIR/certs" && cd "$LAB_DIR/certs"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout lab-ca.key -out lab-ca.pem -days 3 -subj "/CN=artex-lab-upstream-ca" \
    -addext "basicConstraints=critical,CA:true" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  for entry in "${SERVERS[@]}"; do
    n="${entry% *}"; mkdir -p "$LAB_DIR/$n"
    openssl req -newkey rsa:2048 -nodes -keyout "$LAB_DIR/$n/leaf.key" -out "$n.csr" -subj "/CN=$n.lab.test" 2>/dev/null
    printf 'subjectAltName=DNS:%s.lab.test\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:false\n' "$n" > "$n.ext"
    openssl x509 -req -in "$n.csr" -CA lab-ca.pem -CAkey lab-ca.key -CAcreateserial -out "$LAB_DIR/$n/leaf.pem" -days 3 -extfile "$n.ext" 2>/dev/null
    chmod 644 "$LAB_DIR/$n/leaf.key"
  done
}

case "${1:-}" in
  up)
    : "${ARTEX_IMAGE:?set ARTEX_IMAGE to the sha256:<64 hex> image ID}"
    certs
    sed -e "s|@START@|$(date -u -d '-1 day' +%FT%TZ)|" -e "s|@END@|$(date -u -d '+3 days' +%FT%TZ)|" -e "s|@IMAGE@|$ARTEX_IMAGE|" \
      "$here/manifest.yaml.in" > "$LAB_DIR/manifest.yaml"
    echo "lab-placeholder-not-a-key" > "$LAB_DIR/llm.key"
    docker network inspect "$NET" >/dev/null 2>&1 || docker network create --internal --subnet 198.51.100.0/24 --gateway 198.51.100.1 "$NET" >/dev/null
    for entry in "${SERVERS[@]}"; do
      n="${entry% *}"; ip="${entry#* }"
      docker rm -f "artex-lab-$n" >/dev/null 2>&1 || true
      docker run -d --name "artex-lab-$n" --network "$NET" --ip "$ip" -v "$LAB_DIR/$n:/certs:ro" \
        -v "$here/upstream.py:/upstream.py:ro" python:3.14-slim python -u /upstream.py "$n" >/dev/null
    done
    ;;
  attach)
    gate="$(docker ps -q -f label=com.docker.compose.service=gate -f "label=com.docker.compose.project=artex-lab-bringup")"
    docker network connect "$NET" "$gate"
    ;;
  env)
    cat <<ENV
export LAB_DIR="$LAB_DIR" ARTEX_HOME="$ARTEX_HOME" ARTEX="$here/artex-lab" MANIFEST="$LAB_DIR/manifest.yaml" LLM_KEY_FILE="$LAB_DIR/llm.key"
export ENGAGEMENT=lab-bringup APP_HOST=app.lab.test BLOCKED_IP=198.51.100.7 TOOL_IMAGE="$TOOL_IMAGE_REF"
ENV
    ;;
  down)
    for entry in "${SERVERS[@]}"; do docker rm -f "artex-lab-${entry% *}" >/dev/null 2>&1 || true; done
    docker network rm "$NET" >/dev/null 2>&1 || true
    rm -rf "$LAB_DIR"
    ;;
  *) echo "usage: lab.sh up|attach|env|down" >&2; exit 2 ;;
esac
