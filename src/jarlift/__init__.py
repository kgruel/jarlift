"""Read one domain's cookies from a local browser profile, in memory."""

from __future__ import annotations

from collections.abc import Generator, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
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

Browser = Literal["brave", "chrome", "chromium", "edge", "opera", "vivaldi", "whale", "firefox", "safari"]


@dataclass(frozen=True)
class Cookie:
    name: str
    value: str = field(repr=False)
    domain: str
    host_only: bool
    path: str
    secure: bool
    expires: int | None


class Jar(Mapping[str, str]):
    domain: str

    def __init__(self, cookies: Iterable[Cookie], *, domain: str, browser: str, store: Path | None) -> None:
        raise NotImplementedError

    def __getitem__(self, name: str) -> str:
        raise NotImplementedError

    def __iter__(self) -> Iterator[str]:
        raise NotImplementedError

    def __len__(self) -> int:
        raise NotImplementedError

    def cookies(self) -> tuple[Cookie, ...]:
        raise NotImplementedError

    def header(self, url: str, *, now: float | None = None) -> str:
        raise NotImplementedError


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
