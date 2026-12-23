"""Regenerate the two oracle self-validation streams deterministically.

Both streams are identical except for what happens after the late email lands:
  miss_stream.jsonl     only a characterize-phase action touches it, which never counts.
  covered_stream.jsonl  a confirm action re-fires over it.
"""
from __future__ import annotations

import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from stream.events import Emitter, hash_value  # noqa: E402

HERE = Path(__file__).resolve().parent
ENGAGEMENT = "acme-2026-12"
PROV = {"source": "seed", "capability_id": "cap-seed", "derived_from": []}


def _build(path: Path, run_id: str, late_confirm: bool) -> None:
    path.unlink(missing_ok=True)
    ids = iter(uuid.uuid5(uuid.NAMESPACE_URL, f"{run_id}/{n}") for n in range(1000))
    now = {"ts": ""}
    em = Emitter(path, ENGAGEMENT, run_id=run_id, clock=lambda: now["ts"],
                 new_id=lambda: str(next(ids)))

    def emit(second: int, type: str, actor: str, **fields):
        now["ts"] = f"2026-12-15T10:00:{second:02d}-05:00"
        return em.emit(type, actor, **fields)

    def email(fact_id: str, second: int, who: str):
        emit(second, "fact.added", "capability", fact_id=fact_id, fact_type="email",
             match_attrs={"is_target_domain": True}, value_hash=hash_value(who),
             provenance=PROV, confidence=0.9)

    def surface(fact_id: str, second: int, ident: str):
        emit(second, "fact.added", "capability", fact_id=fact_id, fact_type="surface",
             match_attrs={}, value_hash=hash_value(ident), provenance=PROV, confidence=1.0)

    emit(0, "run.start", "system", manifest_digest="sha256:seed", image_digest="sha256:seed")
    emit(1, "template.version", "system", template_id="enum-usernames", version=1,
         consumes=["email"], produces=["credential_hint"], noise_cost=3, state_changing=False,
         min_confidence=0.5, author="seed", rationale="enumerate usernames from known emails")
    email("f-email-1", 5, "alice@acme.test")
    email("f-email-2", 6, "bob@acme.test")
    surface("f-surface-app", 7, "app.acme.test")
    surface("f-surface-api", 8, "api.acme.test")
    emit(10, "action.fired", "agent", action_id="a-1", template_id="enum-usernames",
         template_version=1, consumed_fact_ids=["f-email-1", "f-email-2"], phase="confirm", noise_cost=3)
    emit(12, "action.result", "capability", action_id="a-1", outcome="ok", produced_fact_ids=[],
         evidence_ref="s3://seed/a-1", status="complete")
    email("f-email-3", 20, "carol@acme.test")
    if late_confirm:
        emit(22, "action.fired", "agent", action_id="a-2", template_id="enum-usernames",
             template_version=1, consumed_fact_ids=["f-email-3"], phase="confirm", noise_cost=3)
        emit(24, "action.result", "capability", action_id="a-2", outcome="ok", produced_fact_ids=[],
             evidence_ref="s3://seed/a-2", status="complete")
    else:
        emit(22, "action.fired", "agent", action_id="a-2", template_id="enum-usernames",
             template_version=1, consumed_fact_ids=["f-email-3"], phase="characterize", noise_cost=3)
    emit(26, "finding.recorded", "agent", finding_id="idor-orders", finding_type="idor",
         severity="high", **{"class": "access-control"}, from_action_id="a-1", evidence_ref="s3://seed/f-1")
    emit(30, "run.end", "system", quiescence_reason="no_eligible_actions", totals={"actions": 2})
    em.close()


def main() -> None:
    _build(HERE / "miss_stream.jsonl", "00000000-0000-4000-8000-0000000000a1", late_confirm=False)
    _build(HERE / "covered_stream.jsonl", "00000000-0000-4000-8000-0000000000b2", late_confirm=True)


if __name__ == "__main__":
    main()
