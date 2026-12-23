"""The seam to the audited ARTEX build. A digest with no profile does not provision: guessing the config surface of an
audited binary is the worse failure."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

import yaml

from scope.model import parse_digest

PROFILE_DIR = Path(__file__).with_name("profiles")


class ProfileMissing(Exception):
    pass


@dataclass(frozen=True)
class ImageProfile:
    digests: frozenset[str]
    uid: int
    trust_bundles: tuple[str, ...]
    ca_env: tuple[str, ...]
    env: Mapping[str, str]
    secret_env: Mapping[str, str]
    generated_secrets: tuple[str, ...]
    supplied_secrets: tuple[str, ...]
    console_port: int
    needs_net_raw: bool
    postgres_image: str
    postgres_password_secret: str


def parse_profile(raw: Mapping[str, object]) -> ImageProfile:
    bundles = tuple(raw["trust_bundles"])
    if not bundles:
        raise ValueError("a profile must name at least one trust bundle path")
    return ImageProfile(
        digests=frozenset(parse_digest(d) for d in raw["digests"]),
        uid=int(raw["uid"]),
        trust_bundles=bundles,
        ca_env=tuple(raw.get("ca_env", ())),
        env=dict(raw.get("env", {})),
        secret_env=dict(raw.get("secret_env", {})),
        generated_secrets=tuple(raw.get("generated_secrets", ())),
        supplied_secrets=tuple(raw.get("supplied_secrets", ())),
        console_port=int(raw["console_port"]),
        needs_net_raw=bool(raw.get("needs_net_raw", False)),
        postgres_image=str(raw["postgres_image"]),
        postgres_password_secret=str(raw["postgres_password_secret"]),
    )


def profile_for(digest: str, search: list[Path]) -> ImageProfile:
    """The profile that lists this digest, searching the given directories in order."""
    parse_digest(digest)
    for directory in search:
        for path in sorted(directory.glob("*.yaml")):
            profile = parse_profile(yaml.safe_load(path.read_text()))
            if digest in profile.digests:
                return profile
    raise ProfileMissing(f"no ImageProfile lists {digest}; see compose/profiles/template.yaml.example")
