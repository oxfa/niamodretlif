"""Acquire and carry one Public Suffix List snapshot per batch."""

from __future__ import annotations

import hashlib
import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
from pathlib import Path
from tempfile import NamedTemporaryFile

import fcntl
import publicsuffix2
import requests
from pydantic import BaseModel, ConfigDict, StrictStr, ValidationError, model_validator

_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
_MAX_BYTES = 2 * 1024 * 1024
_REFRESH_SECONDS = 24 * 60 * 60


@lru_cache(maxsize=4)
def _parse(text: str) -> publicsuffix2.PublicSuffixList:
    lines = text.splitlines()
    end = -1
    for section in ("ICANN", "PRIVATE"):
        try:
            start = lines.index(f"// ===BEGIN {section} DOMAINS===", end + 1)
            end = lines.index(f"// ===END {section} DOMAINS===", start + 1)
        except ValueError as exc:
            raise ValueError(f"Public Suffix List is missing the {section} section") from exc
        if not any(line.strip() and not line.startswith("//") for line in lines[start + 1:end]):
            raise ValueError(f"Public Suffix List has an empty {section} section")
    return publicsuffix2.PublicSuffixList(lines)


class PublicSuffixSnapshot(BaseModel):
    """Exact UTF-8 list text and its SHA-256 digest carried in a handoff."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    text: StrictStr
    sha256: StrictStr

    @classmethod
    def from_bytes(cls, data: bytes) -> PublicSuffixSnapshot:
        """Decode the list and compute its SHA-256 digest."""
        return cls(text=data.decode("utf-8"), sha256=hashlib.sha256(data).hexdigest())

    @model_validator(mode="after")
    def _validate_snapshot(self) -> PublicSuffixSnapshot:
        data = self.text.encode("utf-8")
        if len(data) > _MAX_BYTES:
            raise ValueError("Public Suffix List exceeds the size limit")
        if hashlib.sha256(data).hexdigest() != self.sha256:
            raise ValueError("Public Suffix List checksum mismatch")
        _parse(self.text)
        return self

    def index(self) -> publicsuffix2.PublicSuffixList:
        """Return the parsed public suffix index."""
        return _parse(self.text)


_snapshot: ContextVar[PublicSuffixSnapshot | None] = ContextVar(
    "public_suffix_snapshot", default=None
)


@contextmanager
def use_public_suffix_snapshot(snapshot: PublicSuffixSnapshot) -> Iterator[None]:
    """Scope domain lookups to the selected snapshot during a stage operation."""
    token = _snapshot.set(snapshot)
    try:
        yield
    finally:
        _snapshot.reset(token)


def current_public_suffix_snapshot() -> PublicSuffixSnapshot:
    """Return the bound snapshot or select one through the runtime cache."""
    snapshot = _snapshot.get()
    return snapshot if snapshot is not None else _acquire_snapshot()


def _acquire_snapshot() -> PublicSuffixSnapshot:
    cache_home = os.environ.get("XDG_CACHE_HOME")
    cache_dir = (Path(cache_home) if cache_home else Path.home() / ".cache") / "workflow-pipeline"
    cache_dir.mkdir(parents=True, exist_ok=True)
    path = cache_dir / "public_suffix_list.dat"
    with (cache_dir / "public_suffix_list.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if path.is_file() and time.time() - path.stat().st_mtime < _REFRESH_SECONDS:
            try:
                return PublicSuffixSnapshot.from_bytes(path.read_bytes())
            except (UnicodeDecodeError, ValidationError):
                # Refresh invalid cache contents even if the file is still fresh.
                pass
        data = _download()
        snapshot = PublicSuffixSnapshot.from_bytes(data)
        handle = NamedTemporaryFile(dir=cache_dir, delete=False)
        temporary = Path(handle.name)
        try:
            with handle:
                handle.write(data)
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
        return snapshot


def _download() -> bytes:
    data = bytearray()
    with requests.get(_URL, timeout=(5, 15), stream=True) as response:
        response.raise_for_status()
        for chunk in response.iter_content(chunk_size=64 * 1024):
            data.extend(chunk)
            if len(data) > _MAX_BYTES:
                raise ValueError("Public Suffix List exceeds the size limit")
    return bytes(data)
