"""The Jar and its Cookie: one domain's cookies, read-only, with values kept out of every repr."""

from __future__ import annotations

import ipaddress
import re
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from ._errors import AmbiguousCookie

_LABEL = re.compile(r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?")
_BREAKS = re.compile(r"[\t\r\n\x00\ud800-\udfff]")  # and lone surrogates, which UTF-8 cannot encode


def normalise_domain(domain: str) -> str:
    """Lower-case `domain` and drop one leading dot. Refuse anything that is not a host name of
    two or more labels, so that no domain argument can select every cookie of a top-level domain."""
    text = domain.lower()
    text = text.removeprefix(".")
    labels = text.split(".")
    if len(text) > 253 or len(labels) < 2 or not all(_LABEL.fullmatch(label) for label in labels):
        raise ValueError(f"domain must be a host name with at least two labels, not {domain!r}")
    return text


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def in_domain(host: str, domain: str) -> bool:
    """True when `host` is `domain` or one of its subdomains. Both are normalised. An IP address
    has no subdomains and is no one's subdomain: it matches only itself (RFC 6265 section 5.1.3)."""
    return host == domain or (host.endswith("." + domain) and not _is_ip_address(host))


def select(domain: str, names: Iterable[str] | None) -> tuple[str, Callable[[str, str], bool]]:
    """Normalise `domain` and `names`, and return a test of `(host, name)` for the cookies they pick:
    the domain and its subdomains, and only the given names when `names` is not None."""
    jar_domain = normalise_domain(domain)
    if isinstance(names, str):
        raise TypeError("names must be a collection of cookie names, not one string")
    wanted = None if names is None else frozenset(names)
    if wanted is not None and not wanted:
        raise ValueError("names is empty; pass None to read every cookie of the domain")

    def picks(host: str, name: str) -> bool:
        return in_domain(host, jar_domain) and (wanted is None or name in wanted)

    return jar_domain, picks


@dataclass(frozen=True)
class Cookie:
    """One cookie. `domain` is lower case with no leading dot; `host_only` says whether it goes to
    that host alone (True) or to its subdomains too. `expires` is Unix seconds, None for a session
    cookie. The value never appears in `repr`."""

    name: str
    value: str = field(repr=False)
    domain: str
    host_only: bool
    path: str
    secure: bool
    expires: int | None

    def __post_init__(self) -> None:
        for label, text in (("name", self.name), ("path", self.path), ("domain", self.domain)):
            if _BREAKS.search(text):
                raise ValueError(f"cookie {self.name!r}: {label} holds a tab, line break, NUL or lone surrogate")
        if _BREAKS.search(self.value):
            raise ValueError(f"cookie {self.name!r}: value holds a tab, line break, NUL or lone surrogate")
        if self.domain != self.domain.lower() or self.domain.startswith(".") or not self.domain:
            raise ValueError(f"cookie {self.name!r}: domain {self.domain!r} must be lower case with no leading dot")

    def matches(self, scheme: str, host: str, path: str, now: float) -> bool:
        """RFC 6265 section 5.4: would a user agent send this cookie on this request?"""
        if self.host_only:
            if host != self.domain:
                return False
        elif not in_domain(host, self.domain):
            return False
        if path != self.path and not (
            path.startswith(self.path) and (self.path.endswith("/") or path[len(self.path)] == "/")
        ):
            return False
        if self.secure and scheme != "https":
            return False
        return self.expires is None or self.expires > now


class Jar(Mapping[str, str]):
    """One domain's cookies, read-only. `jar[name]` is a value; `cookies()` is every Cookie.

    The order is the store's: creation order for Chromium and Firefox, file order for Safari and
    a Netscape file. `repr` shows the domain and cookie names only.
    """

    def __init__(
        self,
        cookies: Iterable[Cookie],
        *,
        domain: str,
        browser: str = "",
        store: Path | None = None,
    ) -> None:
        self.domain = normalise_domain(domain)
        self.browser = browser
        self.store = store
        held = tuple(cookies)
        seen: set[tuple[str, str, bool, str]] = set()
        by_name: dict[str, list[Cookie]] = {}
        for cookie in held:
            if not in_domain(cookie.domain, self.domain):
                raise ValueError(f"cookie {cookie.name!r} is for {cookie.domain!r}, outside {self.domain!r}")
            key = (cookie.name, cookie.domain, cookie.host_only, cookie.path)
            if key in seen:
                raise ValueError(f"cookie {cookie.name!r} appears twice for {cookie.domain!r} path {cookie.path!r}")
            seen.add(key)
            by_name.setdefault(cookie.name, []).append(cookie)
        self._cookies = held
        self._by_name = by_name

    def __getitem__(self, name: str) -> str:
        found = self._by_name[name]
        if len(found) > 1:
            places = ", ".join(f"{c.domain}{c.path}" for c in found)
            raise AmbiguousCookie(f"cookie {name!r} is set on {places}; use Jar.cookies()")
        return found[0].value

    def __contains__(self, name: object) -> bool:
        return name in self._by_name

    def __iter__(self) -> Iterator[str]:
        return iter(self._by_name)

    def __len__(self) -> int:
        return len(self._by_name)

    def __eq__(self, other: object) -> bool:
        """Two jars are equal when they hold the same cookies, in the same order, for the same
        domain, as two OrderedDicts compare. Against another mapping a jar compares by name and
        value; an ambiguous jar has no single value for a name, so it equals no other mapping."""
        if isinstance(other, Jar):
            return self.domain == other.domain and self._cookies == other._cookies
        if not isinstance(other, Mapping):
            return NotImplemented
        if any(len(found) > 1 for found in self._by_name.values()):
            return False
        return {name: found[0].value for name, found in self._by_name.items()} == dict(other.items())

    def __repr__(self) -> str:
        return f"Jar(domain={self.domain!r}, browser={self.browser!r}, names={list(self._by_name)!r})"

    __str__ = __repr__

    def cookies(self) -> tuple[Cookie, ...]:
        return self._cookies

    def header(self, url: str, *, now: float | None = None) -> str:
        """The `Cookie` header value a browser would send to `url`: RFC 6265 section 5.4, with
        longer paths first and ties in store order. Empty when nothing matches."""
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("header() needs an http or https URL with a host")
        when = time.time() if now is None else now
        path = parts.path or "/"
        sent = [c for c in self._cookies if c.matches(parts.scheme, parts.hostname, path, when)]
        sent.sort(key=lambda c: -len(c.path))
        return "; ".join(f"{c.name}={c.value}" if c.name else c.value for c in sent)
