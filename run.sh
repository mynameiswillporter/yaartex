#!/usr/bin/env bash
# Validates the manifest, scores both oracle fixtures, answers two scope questions, then runs every test.
# Exits nonzero if anything fails or if the oracle mis-scores a fixture. The infra smoke scripts in smoke/ need Docker and
# are only syntax-checked here.
set -euo pipefail
cd "$(dirname "$0")"
PY="${PYTHON:-python3}"
ORACLE=("$PY" oracle/oracle.py --specs oracle/match_specs.yaml --key oracle/answer_key.yaml)

echo "### manifest"
"$PY" manifest/validate.py manifest/example.yaml

echo "### oracle: miss_stream must score a miss (gate at 0 must fail)"
if "${ORACLE[@]}" --stream fixtures/miss_stream.jsonl --max-miss-rate 0; then
  echo "FAIL: oracle did not flag the seeded miss" >&2
  exit 1
fi

echo "### oracle: covered_stream must score miss_rate 0 (gate at 0 must pass)"
"${ORACLE[@]}" --stream fixtures/covered_stream.jsonl --max-miss-rate 0

echo "### oracle: both runs as a distribution"
"${ORACLE[@]}" --stream fixtures/miss_stream.jsonl fixtures/covered_stream.jsonl | tail -2

echo "### scope explain: the same plan the proxy uses (exit 1 = block, which is what these two must be)"
for case in "DELETE https://app.acme.test/api/users/9" "GET https://app.acme.test/%2e%2e/admin/x"; do
  rc=0
  "$PY" artex scope explain manifest/example.yaml $case 2>/dev/null || rc=$?
  [[ $rc -eq 1 ]] || { echo "FAIL: scope explain exited $rc, wanted 1 (block): $case" >&2; exit 1; }
done

echo "### infra smoke scripts: syntax only (they need a Docker host)"
for script in smoke/*.sh; do bash -n "$script"; done

echo "### tests: scope, audit, proxy, compose, parity, and the rootless-netns containment run"
"$PY" -m unittest discover -s tests -t . -v
echo "ALL OK"
