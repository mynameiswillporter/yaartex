"""Path scope: canonicalize a request target the way a hostile client and a lenient backend might disagree about it.

`normalize_path` returns one comparison form or raises `Ambiguous`. Callers treat Ambiguous as a block, so every
doubt widens the deny and never narrows it.
"""
from __future__ import annotations

import re
import unicodedata
from functools import lru_cache
from urllib.parse import unquote

MAX_DECODE_ROUNDS = 3


class Ambiguous(ValueError):
    """The target has no single reading. The caller must block."""


def normalize_path(target: str) -> str:
    path = _split_off_query(target)
    if not path.startswith("/"):
        raise Ambiguous(f"not an origin-form path: {target!r}")
    path = _decode_to_fixpoint(path)
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        raise Ambiguous("control character in path")
    if "?" in path or "#" in path:
        raise Ambiguous("encoded query or fragment delimiter in path")
    segments: list[str] = []
    for raw in path.split("/"):
        seg = raw.split(";", 1)[0]
        if seg in ("", "."):
            continue
        if seg == "..":
            if segments:
                segments.pop()
            continue
        seg = seg.rstrip(" .")
        if seg:
            segments.append(seg)
    return "/" + "/".join(segments)


def _split_off_query(target: str) -> str:
    for delim in ("#", "?"):
        target = target.split(delim, 1)[0]
    return target


def _decode_to_fixpoint(path: str) -> str:
    for _ in range(MAX_DECODE_ROUNDS + 1):
        try:
            decoded = unquote(path, errors="strict")
        except UnicodeDecodeError as exc:
            raise Ambiguous("invalid or overlong UTF-8 in percent-encoding") from exc
        decoded = unicodedata.normalize("NFKC", decoded).replace("\\", "/").casefold()
        if "\x00" in decoded:
            raise Ambiguous("NUL in path")
        if decoded == path:
            return path
        path = decoded
    raise Ambiguous(f"still percent-encoded after {MAX_DECODE_ROUNDS} decode rounds")


@lru_cache(maxsize=None)
def compile_pattern(raw: str) -> re.Pattern[str]:
    """`*` spans `/`. `/x/*` also matches `/x` itself, so the prefix directory is denied along with its contents."""
    if not raw.startswith(("/", "*")):
        raise ValueError(f"path pattern must start with '/' or '*': {raw!r}")
    pat = re.sub(r"/{2,}", "/", raw.casefold())
    if len(pat) > 1 and pat.endswith("/"):
        pat = pat[:-1]
    if pat.endswith("/*"):
        body = _glob(pat[:-2])
        return re.compile(rf"^{body}(/.*)?$", re.DOTALL)
    return re.compile(rf"^{_glob(pat)}$", re.DOTALL)


def _glob(pattern: str) -> str:
    return ".*".join(re.escape(part) for part in pattern.split("*"))


def path_matches(raw_pattern: str, normalized_path: str) -> bool:
    return compile_pattern(raw_pattern).match(normalized_path) is not None
