"""`artex`: argument parsing and printing only. Exit codes: 0 ok, 1 refused or blocked, 2 error."""
from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from audit.client import AuditUnavailable
from compose import lifecycle, secrets as secrets_mod
from compose.effects import Docker, HostFence
from compose.image import ProfileMissing
from manifest.load import Manifest, ManifestInvalid, load
from scope.compile import compile_plan, llm_endpoint, required_hosts
from scope.explain import explain
from scope.model import Hostname
from scope.plan import PinTable, PlanError, ScopePlan

EXPECTED = (lifecycle.ProvisionError, ManifestInvalid, PlanError, ProfileMissing, AuditUnavailable,
            secrets_mod.SecretMissing, ValueError, LookupError)


def _existing_file(text: str) -> Path:
    path = Path(text).resolve()
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"not a file: {text}")
    return path


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="artex", description="Scoped, contained stock ARTEX for one engagement.")
    ap.add_argument("--home", help="engagement state directory (default $ARTEX_HOME or ~/.artex)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("provision", help="stand up the contained stack from a manifest; idempotent")
    p.add_argument("manifest", type=Path)
    p.add_argument("--image-repo", help="pull the pinned ARTEX digest from this repository")
    p.add_argument("--secret", action="append", default=[], metavar="NAME=VALUE|@FILE")
    p.add_argument("--console-bind", default="127.0.0.1")
    p.add_argument("--upstream-ca", type=_existing_file, help="extra CA the gate trusts for the targets' real certificates")

    for name, text in (("run", "start ARTEX under supervision; Ctrl-C is the kill switch"),
                       ("stop", "kill switch from another shell"), ("status", "show the stack's state")):
        sub.add_parser(name, help=text).add_argument("engagement")
    t = sub.add_parser("teardown", help="remove the stack and local state, keeping the audit record")
    t.add_argument("engagement")
    t.add_argument("--evidence-dir", type=Path)
    t.add_argument("--accept-unclosed", action="store_true",
                   help="tear down although a run has no run.end and cannot be closed; the gap is recorded beside the evidence")

    sc = sub.add_parser("scope", help="inspect scope").add_subparsers(dest="scope_cmd", required=True)
    e = sc.add_parser("explain", help="what the proxy would decide for one request; no Docker needed")
    e.add_argument("manifest", type=Path)
    e.add_argument("method")
    e.add_argument("url")
    e.add_argument("--pins", type=Path, help="JSON {host: [ip, ...]}; default is the engagement's frozen pins, else synthetic")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _dispatch(args)
    except EXPECTED as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _dispatch(args: argparse.Namespace) -> int:
    host = lifecycle.HostConfig.from_env(
        **({"home": args.home} if args.home else {}),
        **({"image_repo": args.image_repo, "console_bind": args.console_bind, "upstream_ca": args.upstream_ca}
           if args.cmd == "provision" else {}),
    )
    docker = Docker()
    if args.cmd == "scope":
        return _explain(args, host)
    fence = HostFence.for_daemon(docker.rootless()) if args.cmd in ("provision", "run", "teardown") else None
    if args.cmd == "provision":
        result = lifecycle.provision(args.manifest, host, secrets_mod.parse_flags(args.secret), docker, fence)
        for note in result.notes:
            print(f"warning: {note}", file=sys.stderr)
        print(f"provisioned{'' if result.changed else ' (no change)'}  spec {result.engagement.spec_hash[:12]}")
        return 0
    eng = lifecycle.Engagement.open(host, args.engagement)
    if args.cmd == "run":
        r = lifecycle.run(eng, docker, fence)
        print(f"run {r.run_id} ended  quiescence_reason={r.quiescence_reason}  events={r.events}  scope.decision={dict(r.decisions)}")
    elif args.cmd == "stop":
        lifecycle.stop(eng, docker)
        print("stopped: egress is deny-all and ARTEX is down")
    elif args.cmd == "status":
        s = lifecycle.status(eng, docker)
        print(f"{eng.id}  phase={s.phase}")
        for name, state in s.services.items():
            print(f"  {name:13} {state}")
    else:
        kept = lifecycle.teardown(eng, docker, fence, args.evidence_dir, args.accept_unclosed)
        print("evidence   " + (", ".join(map(str, kept)) or "none") + "\nremoved    stack, volumes, CA key, secrets, engagement dir")
    return 0


def _explain(args: argparse.Namespace, host: lifecycle.HostConfig) -> int:
    m = load(args.manifest)
    plan, note = plan_for_explain(m, args.pins, host.home / m.engagement_id / "pins.json")
    d = explain(plan, args.method.upper(), args.url)
    print(f"{d.verdict.value}  layer={d.layer.value}  rule={d.rule.render()}  {d.destination}")
    if note:
        print(f"({note})", file=sys.stderr)
    return 0 if d.verdict.value == "allow" else 1


def plan_for_explain(m: Manifest, pins_file: Path | None, frozen: Path) -> tuple[ScopePlan, str]:
    """Frozen or supplied pins when there are any. Otherwise synthetic ones: an app-layer verdict does not depend on
    which address a name resolves to. A placeholder LLM url (as in manifest/example.yaml) is replaced for the same reason."""
    try:
        llm_endpoint(m.llm_url)
    except PlanError:
        m = dataclasses.replace(m, llm_url="https://llm.explain.invalid/")
    source = pins_file or (frozen if frozen.exists() else None)
    if source is not None:
        raw = json.loads(source.read_text())
        pins: PinTable = {Hostname(h): frozenset(map(IPv4Address, ips)) for h, ips in raw.items()}
        note = ""
    else:
        pins = synthetic_pins(m)
        note = "pins are synthetic; pass --pins or provision to use real ones"
    pins = {**{Hostname("llm.explain.invalid"): frozenset({IPv4Address("192.0.2.254")})}, **pins}
    return compile_plan(m, pins), note


def synthetic_pins(m: Manifest) -> PinTable:
    nets = [e for _, e in m.net_allow if isinstance(e, IPv4Network)]
    pins: dict[Hostname, frozenset[IPv4Address]] = {}
    for i, name in enumerate(required_hosts(m)):
        inside = next((n.network_address + 1 + i for n in nets if n.num_addresses > i + 2), None)
        pins[name] = frozenset({inside or IPv4Address(f"192.0.2.{i + 1}")})
    return pins


if __name__ == "__main__":
    sys.exit(main())
