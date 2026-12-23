"""Validate an engagement manifest and print the digest that lands in run.start.

v2-only fields (accepted and validated, but stock ARTEX v1 ignores them):
  intensity.coverage_mode
  intensity.exploitation_depth beyond "confirm"
  anything a scheduler / control plane would consume
v1 reads only scope, intensity (noise_ceiling, destructive_allowed), authorized, plumbing.
`measurement` is read by the gate, not by ARTEX.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path

import yaml

SCHEMA_PATH = Path(__file__).with_name("schema.json")

V2_ONLY_FIELDS = ("intensity.coverage_mode", "intensity.exploitation_depth")


class _StrTimestampLoader(yaml.SafeLoader):
    """Keep RFC3339 values as the strings written in the file, so the digest is stable."""


_StrTimestampLoader.yaml_implicit_resolvers = {
    ch: [(tag, rx) for tag, rx in resolvers if tag != "tag:yaml.org,2002:timestamp"]
    for ch, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def load_manifest(path: str | Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        return yaml.load(fh, Loader=_StrTimestampLoader)


def load_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def manifest_digest(manifest: dict) -> str:
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _is_type(value: object, name: str) -> bool:
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return isinstance(value, {"string": str, "boolean": bool, "object": dict, "array": list}[name])


def _resolve(schema: dict, root: dict) -> dict:
    ref = schema.get("$ref")
    if ref is None:
        return schema
    node = root
    for part in ref.removeprefix("#/").split("/"):
        node = node[part]
    return node


def _fallback_errors(value: object, schema: dict, root: dict, path: str) -> list[str]:
    """Covers exactly the keywords schema.json uses; used only when jsonschema is absent."""
    schema = _resolve(schema, root)
    errs: list[str] = []
    if "const" in schema and value != schema["const"]:
        errs.append(f"{path}: must equal {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errs.append(f"{path}: must be one of {schema['enum']}")
    if "type" in schema and not _is_type(value, schema["type"]):
        return errs + [f"{path}: expected {schema['type']}"]
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errs.append(f"{path}: too short")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errs.append(f"{path}: does not match {schema['pattern']}")
    if _is_type(value, "number"):
        if "minimum" in schema and value < schema["minimum"]:
            errs.append(f"{path}: below minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errs.append(f"{path}: above maximum {schema['maximum']}")
        if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]:
            errs.append(f"{path}: must exceed {schema['exclusiveMinimum']}")
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for key in schema.get("required", []):
            if key not in value:
                errs.append(f"{path}: missing required '{key}'")
        extra = schema.get("additionalProperties", True)
        for key, sub in value.items():
            if key in props:
                errs += _fallback_errors(sub, props[key], root, f"{path}.{key}")
            elif extra is False:
                errs.append(f"{path}: unexpected '{key}'")
            elif isinstance(extra, dict):
                errs += _fallback_errors(sub, extra, root, f"{path}.{key}")
    if isinstance(value, list) and "items" in schema:
        for i, sub in enumerate(value):
            errs += _fallback_errors(sub, schema["items"], root, f"{path}[{i}]")
    return errs


def schema_errors(manifest: object) -> list[str]:
    schema = load_schema()
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return _fallback_errors(manifest, schema, schema, "$")
    validator = Draft202012Validator(schema)
    return [f"${''.join(f'.{p}' if isinstance(p, str) else f'[{p}]' for p in e.absolute_path)}: {e.message}"
            for e in validator.iter_errors(manifest)]


def semantic_errors(manifest: dict) -> list[str]:
    tb = manifest["engagement"]["time_box"]
    start, end = (datetime.fromisoformat(tb[k]) for k in ("start", "end"))
    return [] if end > start else ["$.engagement.time_box: end must be after start"]


def validate(manifest: object) -> list[str]:
    errs = schema_errors(manifest)
    return errs or semantic_errors(manifest)  # type: ignore[arg-type]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("manifest")
    args = ap.parse_args(argv)
    manifest = load_manifest(args.manifest)
    errs = validate(manifest)
    if errs:
        print(f"INVALID {args.manifest}", file=sys.stderr)
        for e in errs:
            print(f"  {e}", file=sys.stderr)
        return 1
    print(f"VALID {args.manifest}")
    print(f"manifest_digest {manifest_digest(manifest)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
