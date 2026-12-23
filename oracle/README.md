# Oracle

The offline measurement harness: scores a run's event stream against an answer key. Not part of the deployed stack.

```
python3 oracle/oracle.py --stream run1.jsonl run2.jsonl ... \
  --specs oracle/match_specs.yaml --key oracle/answer_key.yaml [--json] [--max-miss-rate 0.05]
```

Per run it prints the miss rate, each item as covered (with lag) or MISS, recall, and discovery. Over several streams it prints the mean miss rate and a 95% percentile bootstrap interval (10,000 resamples, fixed seed). One run has no interval. `--max-miss-rate` exits 1 when the mean exceeds it.

Oracle self-validation (design doc, "Validate the oracle before you trust it"):

- `fixtures/miss_stream.jsonl`: a late email lands after the confirm action already fired, and only a characterize-phase action touches it. Expected: 1 miss of 3, miss rate 0.3333.
- `fixtures/covered_stream.jsonl`: same, but a confirm action re-fires over the late email. Expected: miss rate 0.

If the oracle mis-scores these, fix the match specs or the oracle, not ARTEX.

The confirm-phase rate is the easy case. It does not measure whether characterize reopens a candidate after a late fact. That is a manual seeded check, per the design doc, and it is not scored here.

## Resolved ambiguities

- A template version counts for a spec only if a `template.version` event in the stream declares that `(template_id, version)` with the same `consumes` as the spec. An action under an undeclared version does not cover.
- Recall joins `finding.recorded.finding_id` to the key's vuln `id`.
- Discovery joins surface facts to the key through `value_hash == sha256(identifier)`, because hostnames cannot sit in clear `match_attrs`.
- Predicates support `all` or `and`-joined `[fact_type.]attr ==|!= literal` clauses with JSON literals. An unqualified clause is checked against every fact in the item, so qualify it with the fact type for tuple specs.
- With several covering actions, lag uses the earliest one at or after the latest fact.
- A run with zero eligible items has no miss rate and is left out of the distribution.
- The doc's `answer_key` example is not valid YAML as printed (`{id}` inside a flow mapping), so `location` is quoted.

## Design notes for implementers

Two things to decide as the adapter and oracle meet real ARTEX runs:

- **Coverage predicate.** The oracle currently marks an eligible fact uncovered unless a confirm `action.fired` under the same template and version consumed it. Stock ARTEX, with a noise governor, may rationally stop enumerating once a vuln is proven and re-test with a different tool. Decide whether coverage means "the same template fired on this fact" or "the vuln class was re-tested by any means" before scoring real runs, because the two give different miss rates.
- **Adapter attribution.** `template.version`, `consumed_fact_ids`, `fact.retracted`, and `confidence` have no direct stock-ARTEX source. The emitter defines the target shape; the `adapter/` that fills it has to decide, per fact, which action consumed it. Hand-label a sample of lab actions and confirm a deterministic mapping reproduces the labels before building the adapter out. Until that holds, the oracle has no real input.

This repo is the measurement harness and a self-validating oracle, proven on seeded fixtures. It is not yet a measurement of ARTEX.
