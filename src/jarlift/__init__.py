"""Read one domain's cookies from a local browser profile, in memory."""

from __future__ import annotations

from collections.abc import Generator, Iterable
from contextlib import contextmanager
from os import PathLike
from pathlib import Path
from typing import Literal

from ._errors import (
    AmbiguousCookie,
    AmbiguousProfile,
    FullDiskAccessDenied,
    JarliftError,
    KeyringDenied,
    NoStore,
    PermissionDenied,
    StoreBusy,
    StoreUnreadable,
    Undecryptable,
    UnsafePath,
    Unsupported,
)
from ._jar import Cookie, Jar

Browser = Literal["brave", "chrome", "chromium", "edge", "opera", "vivaldi", "whale", "firefox", "safari"]


def read(
    browser: Browser,
    *,
    domain: str,
    names: Iterable[str] | None = None,
    profile: str | PathLike[str] | None = None,
) -> Jar:
    raise NotImplementedError


def read_file(path: str | PathLike[str], *, domain: str, names: Iterable[str] | None = None) -> Jar:
    raise NotImplementedError


@contextmanager
def netscape_file(jar: Jar) -> Generator[Path]:
    raise NotImplementedError
    yield Path()


__all__ = [
    "AmbiguousCookie",
    "AmbiguousProfile",
    "Browser",
    "Cookie",
    "FullDiskAccessDenied",
    "Jar",
    "JarliftError",
    "KeyringDenied",
    "NoStore",
    "PermissionDenied",
    "StoreBusy",
    "StoreUnreadable",
    "Undecryptable",
    "UnsafePath",
    "Unsupported",
    "netscape_file",
    "read",
    "read_file",
]
