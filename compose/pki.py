"""Per-engagement CA and leaf certificates, by shelling out to openssl.

The CA is EC P-256 with a critical NameConstraints extension that permits only the app hosts, and it expires with the
time box. Leaves are minted here at provision, so the CA key never enters a container.
"""
from __future__ import annotations

import json
import math
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from scope.model import Hostname


@dataclass(frozen=True)
class CA:
    cert: Path
    key: Path


def _run(*cmd: str) -> None:
    subprocess.run(cmd, check=True, capture_output=True)


def _days(not_after: datetime, now: datetime) -> int:
    return max(1, math.ceil((not_after - now).total_seconds() / 86400))


def ensure_ca(directory: Path, names: Sequence[Hostname], not_after: datetime, now: datetime | None = None) -> CA:
    """Reuse the CA when the names and expiry are unchanged; otherwise make a new one."""
    now = now or datetime.now(timezone.utc)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    ca = CA(directory / "ca.crt", directory / "ca.key")
    meta = directory / "ca.json"
    want = {"names": sorted(names), "not_after": not_after.isoformat()}
    if ca.cert.exists() and ca.key.exists() and meta.exists() and json.loads(meta.read_text()) == want:
        return ca
    constraints = ",".join(f"permitted;DNS:{n}" for n in sorted(names)) or "permitted;DNS:invalid"
    _run(
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", str(ca.key), "-out", str(ca.cert), "-days", str(_days(not_after, now)),
        "-subj", "/CN=artex engagement CA",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", f"nameConstraints=critical,{constraints}",
    )
    ca.key.chmod(0o600)
    meta.write_text(json.dumps(want))
    return ca


def mint_leaf(ca: CA, host: Hostname, out_dir: Path, not_after: datetime, now: datetime | None = None) -> tuple[Path, Path]:
    now = now or datetime.now(timezone.utc)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_dir.chmod(0o755)  # bind-mounted into the gate, where the proxy runs as an unprivileged uid
    crt, key, csr, ext = (out_dir / f"{host}.{s}" for s in ("crt", "key", "csr", "ext"))
    _run("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
         "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={host}")
    ext.write_text(f"subjectAltName=DNS:{host}\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n")
    _run("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca.cert), "-CAkey", str(ca.key),
         "-CAcreateserial", "-out", str(crt), "-days", str(_days(not_after, now)), "-extfile", str(ext))
    key.chmod(0o644)  # the gate's unprivileged proxy uid reads it; the 0700 engagement directory keeps it host-private
    csr.unlink()
    ext.unlink()
    return crt, key


def ensure_leaf(ca: CA, host: Hostname, out_dir: Path, not_after: datetime, now: datetime | None = None) -> tuple[Path, Path]:
    """Reuse a leaf this CA issued; mint a new one when the CA was replaced."""
    crt, key = out_dir / f"{host}.crt", out_dir / f"{host}.key"
    if crt.exists() and key.exists():
        issued = subprocess.run(["openssl", "verify", "-CAfile", str(ca.cert), str(crt)], capture_output=True)
        if issued.returncode == 0:
            return crt, key
    return mint_leaf(ca, host, out_dir, not_after, now)


def extend_bundle(image_bundle: bytes, ca_pem: bytes) -> bytes:
    """The image's own trust bundle plus the engagement CA."""
    return image_bundle.rstrip(b"\n") + b"\n" + ca_pem
