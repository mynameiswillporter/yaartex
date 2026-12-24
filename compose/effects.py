"""The impure edge: Docker, DNS and the engagement directory. Everything else in compose/ is pure or takes these as arguments."""
from __future__ import annotations

import io
import json
import os
import socket
import subprocess
import tarfile
from dataclasses import dataclass
from ipaddress import IPv4Address
from pathlib import Path

from scope.model import Hostname


class DockerError(RuntimeError):
    pass


@dataclass(frozen=True)
class ServiceStatus:
    state: str
    health: str


class Docker:
    def __init__(self, runner=subprocess.run) -> None:
        self._run = runner

    def _docker(self, *args: str, check: bool = True, timeout: float = 300) -> subprocess.CompletedProcess:
        proc = self._run(["docker", *args], capture_output=True, timeout=timeout)
        if check and proc.returncode != 0:
            raise DockerError(f"docker {' '.join(args[:3])} failed: {proc.stderr.decode(errors='replace').strip()}")
        return proc

    def _compose(self, compose_file: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        return self._docker("compose", "-f", str(compose_file), "--project-directory", str(compose_file.parent), *args, check=check)

    def rootless(self) -> bool:
        """Under a rootless daemon the operator's uid is container root, so a bind mount the operator owns is writable only by uid 0."""
        proc = self._docker("info", "--format", "{{json .SecurityOptions}}", check=False)
        return "name=rootless" in proc.stdout.decode()

    def image_id(self, ref: str) -> str | None:
        proc = self._docker("image", "inspect", "--format", "{{.Id}}", ref, check=False)
        return proc.stdout.decode().strip() if proc.returncode == 0 else None

    def build(self, tag: str, context: Path, dockerfile: Path) -> str:
        self._docker("build", "-t", tag, "-f", str(dockerfile), str(context), timeout=1800)
        image = self.image_id(tag)
        if image is None:
            raise DockerError(f"built {tag} but cannot inspect it")
        return image

    def copy_from_image(self, ref: str, path: str) -> bytes:
        """Read one file out of an image without starting it: create, cp as a tar stream, remove."""
        cid = self._docker("create", ref).stdout.decode().strip()
        try:
            raw = self._docker("cp", f"{cid}:{path}", "-").stdout
        finally:
            self._docker("rm", "-fv", cid, check=False)
        with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
            data = tar.extractfile(tar.getmembers()[0])
            if data is None:
                raise DockerError(f"{path} in {ref} is not a regular file")
            return data.read()

    def runner_made(self, egress_net: str, task_net_prefix: str) -> tuple[list[str], list[str]]:
        """The runner makes them outside compose, so compose cannot remove them."""
        nets = self._docker("network", "ls", "--format", "{{.Name}}", check=False).stdout.decode().split()
        mine = [n for n in nets if n.startswith(task_net_prefix)]
        containers: dict[str, None] = {}
        for net in [egress_net, *mine]:
            out = self._docker("ps", "-aq", "--filter", f"network={net}", check=False).stdout.decode().split()
            containers.update(dict.fromkeys(out))
        return list(containers), mine

    def remove_runner_made(self, egress_net: str, task_net_prefix: str) -> None:
        containers, nets = self.runner_made(egress_net, task_net_prefix)
        if containers:
            self._docker("rm", "-f", *containers, check=False)
        for net in nets:
            self._docker("network", "rm", net, check=False)

    def force_remove(self, path: Path, image: str) -> None:
        """A task's workspace, chowned by the runner to its worker."""
        self._docker("run", "--rm", "--network", "none", "-v", f"{path.parent}:/parent", "--entrypoint", "rm", image, "-rf", f"/parent/{path.name}")

    def up(self, compose_file: Path, services: list[str]) -> None:
        self._compose(compose_file, "up", "-d", *services)

    def create(self, compose_file: Path, service: str) -> None:
        self._compose(compose_file, "create", service)

    def start(self, compose_file: Path, service: str) -> None:
        self._compose(compose_file, "start", service)

    def stop(self, compose_file: Path, service: str) -> None:
        self._compose(compose_file, "stop", service, check=False)

    def kill(self, compose_file: Path, service: str, signal: str) -> None:
        self._compose(compose_file, "kill", "-s", signal, service, check=False)

    def down(self, compose_file: Path) -> None:
        self._compose(compose_file, "down", "-v", "--remove-orphans", check=False)

    def status(self, compose_file: Path, service: str) -> ServiceStatus:
        proc = self._compose(compose_file, "ps", "-a", "--format", "json", service, check=False)
        for line in proc.stdout.decode().splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            return ServiceStatus(row.get("State", "unknown"), row.get("Health") or "none")
        return ServiceStatus("missing", "none")


class HostFence:
    """Rootless Docker keeps its iptables in the daemon's own network namespace, so the rule goes in through nsenter; a
    rootful daemon's are the host's."""

    def __init__(self, runner=subprocess.run, enter: tuple[str, ...] = ()) -> None:
        self._run = runner
        self._enter = enter

    @classmethod
    def for_daemon(cls, rootless: bool, runtime_dir: Path | None = None, runner=subprocess.run) -> "HostFence":
        if not rootless:
            return cls(runner)
        pid = ((runtime_dir or Path(os.environ["XDG_RUNTIME_DIR"])) / "dockerd-rootless" / "child_pid").read_text().strip()
        return cls(runner, ("nsenter", "-t", pid, "-U", "-n", "--preserve-credentials"))

    def _apply(self, binary: str, flag: str, rule: tuple[str, ...], check: bool = True) -> subprocess.CompletedProcess:
        chain, *rest = rule
        proc = self._run([*self._enter, binary, flag, chain, *rest], capture_output=True)
        if check and proc.returncode != 0:
            raise DockerError(f"{binary} {flag} {chain} failed: {proc.stderr.decode(errors='replace').strip()}")
        return proc

    def _holds(self, binary: str, rule: tuple[str, ...]) -> bool:
        return self._apply(binary, "-C", rule, check=False).returncode == 0

    def holds(self, rules: tuple[tuple[str, tuple[str, ...]], ...]) -> bool:
        return all(self._holds(binary, rule) for binary, rule in rules)

    def ensure(self, rules: tuple[tuple[str, tuple[str, ...]], ...]) -> None:
        for binary, rule in rules:
            if not self._holds(binary, rule):
                self._apply(binary, "-I", rule)

    def remove(self, rules: tuple[tuple[str, tuple[str, ...]], ...]) -> None:
        for binary, rule in rules:
            while self._holds(binary, rule):
                self._apply(binary, "-D", rule)


class Resolver:
    def resolve(self, host: Hostname) -> frozenset[IPv4Address]:
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise LookupError(f"cannot resolve {host}: {exc}") from exc
        return frozenset(IPv4Address(info[4][0]) for info in infos)


def write_atomic(path: Path, text: str, mode: int = 0o644) -> bool:
    """Write only when the bytes differ, through a fresh temp file and a rename. The temp file is created exclusively at
    `mode`, so a stale one left by a crash can neither be reused nor leak its old permissions. A file whose bytes already
    match but whose mode does not is corrected in place. Returns whether it wrote."""
    if path.exists() and path.read_text() == text:
        if path.stat().st_mode & 0o777 != mode:
            path.chmod(mode)
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, path)
    return True
