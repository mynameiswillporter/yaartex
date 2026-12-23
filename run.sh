#!/usr/bin/env bash
# Validates the manifest, scores both oracle fixtures, then runs the tests.
# Exits nonzero if anything fails or if the oracle mis-scores a fixture.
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

echo "### tests"
"$PY" -m unittest discover -s tests -t . -v
echo "ALL OK"
