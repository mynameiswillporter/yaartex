"""Per-engagement secrets: generated ones are created once and reused, supplied ones must come from the operator. No defaults."""
from __future__ import annotations

import secrets as _secrets
from pathlib import Path
from typing import Mapping

from compose.effects import write_atomic
from compose.image import ImageProfile


APP_ROLE = "artex_app"
ADMIN_ROLE = "artex_admin"
ADMIN_SECRET = "db_admin_password"
RUNNER_SECRET = "runner_token"
RUNNER_ENV = "ARTEX_RUNNER_TOKEN"


class SecretMissing(Exception):
    pass


def parse_flags(flags: list[str]) -> dict[str, str]:
    """`name=value` or `name=@/path/to/file`."""
    out: dict[str, str] = {}
    for flag in flags:
        name, sep, value = flag.partition("=")
        if not sep or not name:
            raise ValueError(f"--secret wants name=value or name=@file: {flag!r}")
        out[name] = Path(value[1:]).read_text().strip() if value.startswith("@") else value
    return out


def ensure(directory: Path, profile: ImageProfile, supplied: Mapping[str, str]) -> dict[str, str]:
    """Create-if-missing, so a rerun yields the same values."""
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o700)
    for stale in directory.glob(".*.tmp"):
        stale.unlink()
    values: dict[str, str] = {}
    for name in (ADMIN_SECRET, RUNNER_SECRET, *profile.generated_secrets):
        path = directory / name
        if not path.exists():
            write_atomic(path, _secrets.token_hex(24), 0o600)
        path.chmod(0o600)
        values[name] = path.read_text()
    for name in profile.supplied_secrets:
        path = directory / name
        if name in supplied:
            write_atomic(path, supplied[name], 0o600)
        elif not path.exists():
            raise SecretMissing(f"secret {name!r} is required: pass --secret {name}=@/path/to/file")
        path.chmod(0o600)
        values[name] = path.read_text()
    return values


def write_env_files(directory: Path, profile: ImageProfile, values: Mapping[str, str]) -> None:
    """ARTEX is given the app role's password only. The superuser's lives in postgres.env and nowhere ARTEX can read. The
    panel and the runner share one bearer token, and neither file holds anything else of the other's."""
    visible = {k: v for k, v in values.items() if k != ADMIN_SECRET}
    artex = {
        **{k: v.format_map({**visible, "db_user": APP_ROLE}) for k, v in profile.secret_env.items()},
        RUNNER_ENV: values[RUNNER_SECRET],
    }
    runner = {RUNNER_ENV: values[RUNNER_SECRET]}
    postgres = {
        "POSTGRES_USER": ADMIN_ROLE,
        "POSTGRES_DB": "artex",
        "POSTGRES_PASSWORD": values[ADMIN_SECRET],
        "ARTEX_APP_ROLE": APP_ROLE,
        "ARTEX_APP_PASSWORD": values[profile.postgres_app_password_secret],
    }
    for name, env in (("artex.env", artex), ("postgres.env", postgres), ("runner.env", runner)):
        if any("\n" in v for v in env.values()):
            raise ValueError("an env-file value contains a newline")
        write_atomic(directory / name, "".join(f"{k}={v}\n" for k, v in env.items()), 0o600)
