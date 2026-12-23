"""Shared fixtures: the example manifest made concrete, and its pins."""
from __future__ import annotations

import copy
from ipaddress import IPv4Address
from pathlib import Path

from manifest import validate
from manifest.load import Manifest, parse
from scope.compile import compile_plan
from scope.model import Hostname
from scope.plan import ScopePlan

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = Path(__file__).with_name("golden")
IMAGE = "sha256:" + "ab" * 32
LLM_URL = "https://llm.vendor.example/v1"

PINS = {
    Hostname("app.acme.test"): frozenset({IPv4Address("203.0.113.10")}),
    Hostname("crt.sh"): frozenset({IPv4Address("198.51.100.20")}),
    Hostname("whois.iana.org"): frozenset({IPv4Address("198.51.100.21")}),
    Hostname("dns.google"): frozenset({IPv4Address("198.51.100.22")}),
    Hostname("llm.vendor.example"): frozenset({IPv4Address("198.51.100.30")}),
    Hostname("admin.acme.test"): frozenset({IPv4Address("203.0.113.50")}),
}


def example_raw() -> dict:
    return validate.load_manifest(ROOT / "manifest/example.yaml")


def concrete_raw(**edits) -> dict:
    """example.yaml with its two placeholders filled (image digest, LLM url)."""
    raw = copy.deepcopy(example_raw())
    raw["plumbing"]["artex_image"] = IMAGE
    raw["plumbing"]["llm_endpoint"]["url"] = LLM_URL
    for dotted, value in edits.items():
        node = raw
        *path, last = dotted.split("__")
        for key in path:
            node = node[int(key)] if isinstance(node, list) else node[key]
        node[int(last) if isinstance(node, list) else last] = value
    return raw


def concrete_manifest(**edits) -> Manifest:
    return parse(concrete_raw(**edits))


def example_plan(pins=PINS) -> ScopePlan:
    return compile_plan(concrete_manifest(), pins)


def make_profile():
    from compose.image import parse_profile
    return parse_profile({
        "digests": [IMAGE],
        "uid": 10001,
        "trust_bundles": ["/etc/ssl/certs/ca-certificates.crt"],
        "ca_env": ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"],
        "env": {"ARTEX_LLM_URL": "{llm_url}"},
        "secret_env": {"DATABASE_URL": "postgres://{db_user}:{db_password}@127.0.0.1:5432/artex", "ARTEX_LLM_API_KEY": "{llm_api_key}"},
        "generated_secrets": ["db_password"],
        "supplied_secrets": ["llm_api_key"],
        "console_port": 8081,
        "cap_add": [],
        "postgres_image": "postgres@sha256:" + "cd" * 32,
        "postgres_app_password_secret": "db_password",
        "runner_image": "sha256:" + "11" * 32,
        "worker_image": "sha256:" + "22" * 32,
        "egress_proxy_image": "sha256:" + "33" * 32,
    })
