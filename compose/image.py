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


class ProfileInvalid(ValueError):
    pass


FORCED_ENV: Mapping[str, str] = {"ARTEX_SANDBOX": "required", "ARTEX_TURBO": "off"}
ALLOWED_ENV = frozenset({
    "ARTEX_LLM_URL", "ARTEX_LLM_BASE_URL", "ARTEX_LLM_PROVIDER", "ARTEX_LLM_MODEL", "ARTEX_LLM_REQUEST_TIMEOUT",
    "ARTEX_NOISE_PROFILE", "ARTEX_TARGET_USER_AGENT", "ARTEX_UPDATE_CHECK",
})
ALLOWED_SECRET_ENV = frozenset({
    "DATABASE_URL", "ARTEX_PG_DSN", "ARTEX_PG_HOST", "ARTEX_PG_PORT", "ARTEX_PG_USER", "ARTEX_PG_PASSWORD",
    "ARTEX_PG_DBNAME", "ARTEX_PG_SSLMODE", "ARTEX_LLM_API_KEY", "ARTEX_LLM_CUSTOM_HEADERS", "ARTEX_SECRET_KEY",
})
ALLOWED_CA_ENV = frozenset({
    "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO", "AWS_CA_BUNDLE",
})
ALLOWED_CAPS = frozenset({"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"})
PLAIN_PLACEHOLDERS = ("llm_url", "engagement_id")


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
    cap_add: tuple[str, ...]
    postgres_image: str
    postgres_app_password_secret: str
    runner_image: str
    worker_image: str
    egress_proxy_image: str


def check_profile(profile: ImageProfile) -> None:
    """Every environment key a profile sets must be on an allowlist, and none may be one the wrapper forces. The
    capabilities it adds back must be on one too, and never NET_ADMIN or NET_RAW, which SO_MARK accepts (socket(7)). A
    profile comes from whoever audited a build, and what it can switch off is exactly what containment relies on."""
    if rejected := sorted(set(profile.cap_add) - ALLOWED_CAPS):
        raise ProfileInvalid(f"cap_add {rejected} is not on the allowlist (compose/image.py)")
    for label, keys, allowed in (
        ("env", profile.env, ALLOWED_ENV), ("secret_env", profile.secret_env, ALLOWED_SECRET_ENV),
        ("ca_env", profile.ca_env, ALLOWED_CA_ENV),
    ):
        if forced := sorted(set(keys) & set(FORCED_ENV)):
            raise ProfileInvalid(f"{label} may not set {forced}: the wrapper pins them")
        if rejected := sorted(set(keys) - allowed):
            raise ProfileInvalid(f"{label} key(s) {rejected} are not on the allowlist (compose/image.py)")


def render_env(profile: ImageProfile, plain: Mapping[str, str]) -> dict[str, str]:
    """The profile's non-secret `env` with `{llm_url}` and `{engagement_id}` filled in. A secret placeholder or an unknown
    one is an error, never a literal."""
    try:
        return {k: str(v).format_map({name: plain[name] for name in PLAIN_PLACEHOLDERS}) for k, v in profile.env.items()}
    except (KeyError, IndexError, ValueError) as exc:
        raise ProfileInvalid(f"env may only use {{{'}, {'.join(PLAIN_PLACEHOLDERS)}}}: {exc!r}") from exc


def parse_profile(raw: Mapping[str, object]) -> ImageProfile:
    bundles = tuple(raw["trust_bundles"])
    if not bundles:
        raise ValueError("a profile must name at least one trust bundle path")
    profile = ImageProfile(
        digests=frozenset(parse_digest(d) for d in raw["digests"]),
        uid=int(raw["uid"]),
        trust_bundles=bundles,
        ca_env=tuple(raw.get("ca_env", ())),
        env=dict(raw.get("env", {})),
        secret_env=dict(raw.get("secret_env", {})),
        generated_secrets=tuple(raw.get("generated_secrets", ())),
        supplied_secrets=tuple(raw.get("supplied_secrets", ())),
        console_port=int(raw["console_port"]),
        cap_add=tuple(raw.get("cap_add", ())),
        postgres_image=str(raw["postgres_image"]),
        postgres_app_password_secret=str(raw["postgres_app_password_secret"]),
        runner_image=parse_digest(raw["runner_image"]),
        worker_image=parse_digest(raw["worker_image"]),
        egress_proxy_image=parse_digest(raw["egress_proxy_image"]),
    )
    check_profile(profile)
    return profile


def profile_for(digest: str, search: list[Path]) -> ImageProfile:
    """The profile that lists this digest, searching the given directories in order."""
    parse_digest(digest)
    for directory in search:
        for path in sorted(directory.glob("*.yaml")):
            profile = parse_profile(yaml.safe_load(path.read_text()))
            if digest in profile.digests:
                return profile
    raise ProfileMissing(f"no ImageProfile lists {digest}; see compose/profiles/template.yaml.example")
