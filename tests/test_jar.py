"""The Jar: a read-only mapping of one domain's cookies, its Cookie header, and masked reprs."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st
from strategies import DOMAIN, PATHS, REQUEST_HOSTS, SECRET, cookies, names, secrets

from jarlift import AmbiguousCookie, Cookie, Jar

NOW = 2_000_000_000


def _key(c: Cookie) -> tuple[str, str, bool, str]:
    return (c.name, c.domain, c.host_only, c.path)


unique_cookies = st.lists(cookies(), max_size=12, unique_by=_key)
# Few names, so that one name often sits on two domains or paths.
few_names = st.lists(cookies(names=st.sampled_from(["sid", "tok"])), max_size=6, unique_by=_key)


def _jar(items: list[Cookie]) -> Jar:
    return Jar(items, domain=DOMAIN, browser="test", store=None)


# RFC 6265 rules, written out as the spec states them, as the oracle for J1.
def _domain_match(host: str, cookie: Cookie) -> bool:  # 5.1.3 and 5.4 step 1
    if cookie.host_only:
        return host == cookie.domain
    return host == cookie.domain or host.endswith("." + cookie.domain)


def _path_match(request: str, cookie_path: str) -> bool:  # 5.1.4
    if request == cookie_path:
        return True
    return request.startswith(cookie_path) and (cookie_path.endswith("/") or request[len(cookie_path)] == "/")


def _pair(cookie: Cookie) -> str:
    return f"{cookie.name}={cookie.value}" if cookie.name else cookie.value


@given(
    items=unique_cookies,
    scheme=st.sampled_from(["http", "https"]),
    host=st.sampled_from(REQUEST_HOSTS),
    path=st.sampled_from(PATHS),
)
def test_header_is_the_rfc6265_match(items: list[Cookie], scheme: str, host: str, path: str) -> None:
    """J1. `header(url)` sends exactly the cookies RFC 6265 sends: domain, path, secure and expiry
    match, longer paths first, ties in jar order."""
    sent = [
        c
        for c in items
        if _domain_match(host, c)
        and _path_match(path, c.path)
        and (scheme == "https" or not c.secure)
        and (c.expires is None or c.expires > NOW)
    ]
    sent.sort(key=lambda c: -len(c.path))
    assert _jar(items).header(f"{scheme}://{host.upper()}{path}?q=1", now=NOW) == "; ".join(map(_pair, sent))


@given(address=st.ip_addresses(v=4), mapped=st.booleans(), labels=st.sampled_from([2, 3]))
def test_an_ip_address_domain_matches_only_itself(address: object, mapped: bool, labels: int) -> None:
    """RFC 6265 section 5.1.3: a host that is an IP address domain-matches only the same string.
    A cookie for "0.0.1" is not sent to 127.0.0.1, nor to ::ffff:127.0.0.1."""
    v4 = str(address)
    host, netloc = (f"::ffff:{v4}", f"[::ffff:{v4}]") if mapped else (v4, v4)
    suffix = ".".join(v4.split(".")[-labels:])
    wide = Cookie("sid", SECRET, suffix, host_only=False, path="/", secure=False, expires=None)
    assert _jar_for(suffix, [wide]).header(f"https://{netloc}/", now=NOW) == ""
    exact = Cookie("sid", SECRET, v4, host_only=False, path="/", secure=False, expires=None)
    with pytest.raises(ValueError):
        _jar_for(suffix, [exact])
    assert _jar_for(v4, [exact]).header(f"https://{v4}/", now=NOW) == f"sid={SECRET}"


def _jar_for(domain: str, items: list[Cookie]) -> Jar:
    return Jar(items, domain=domain, browser="test", store=None)


def test_header_examples() -> None:
    host_only = Cookie("h", "1", "example.com", host_only=True, path="/", secure=False, expires=None)
    domain = Cookie("d", "2", "example.com", host_only=False, path="/", secure=False, expires=None)
    deep = Cookie("p", "3", "example.com", host_only=False, path="/a", secure=False, expires=None)
    secure = Cookie("s", "4", "example.com", host_only=False, path="/", secure=True, expires=None)
    jar = _jar([host_only, domain, deep, secure])
    assert jar.header("https://www.example.com/a/b", now=NOW) == "p=3; d=2; s=4"
    assert jar.header("http://example.com/ab", now=NOW) == "h=1; d=2"
    assert jar.header("https://example.com", now=NOW) == "h=1; d=2; s=4"
    with pytest.raises(ValueError):
        jar.header("ftp://example.com/")


@given(items=unique_cookies)
def test_reprs_never_show_a_value(items: list[Cookie]) -> None:
    jar = _jar(items)
    shown = [repr(jar), str(jar), *map(repr, jar.cookies()), *map(str, jar.cookies())]
    assert not any(SECRET in text for text in shown)
    assert all(name in repr(jar) for name in jar)


@given(items=unique_cookies)
def test_mapping_is_by_name_and_refuses_ambiguity(items: list[Cookie]) -> None:
    jar = _jar(items)
    by_name: dict[str, list[Cookie]] = {}
    for c in items:
        by_name.setdefault(c.name, []).append(c)
    assert list(jar) == list(by_name)
    assert len(jar) == len(by_name)
    assert jar.cookies() == tuple(items)
    for name, found in by_name.items():
        if len(found) == 1:
            assert jar[name] == found[0].value
        else:
            with pytest.raises(AmbiguousCookie) as raised:
                jar[name]
            assert SECRET not in str(raised.value)
    with pytest.raises(KeyError):
        jar["\x00absent"]


@pytest.mark.xfail(strict=True, reason="Mapping.__eq__ reads jar[name], which raises AmbiguousCookie")
@given(first=few_names, second=few_names, same=st.booleans())
def test_equality_never_raises(first: list[Cookie], second: list[Cookie], same: bool) -> None:
    """Two jars are equal when they hold the same cookies in the same order for the same domain,
    as two OrderedDicts compare. Against another mapping a jar compares by name and value, and an
    ambiguous jar, which has no single value for a name, equals no other mapping."""
    a, b = _jar(first), _jar(first if same else second)
    assert a == a
    assert (a == b) == (a.cookies() == b.cookies())
    plain = {c.name: c.value for c in first}
    ambiguous = len(plain) < len(first)
    assert (a == plain) == (not ambiguous)
    assert (plain == a) == (not ambiguous)


@given(name=names, value=secrets)
def test_a_jar_is_read_only(name: str, value: str) -> None:
    jar = _jar([Cookie(name, value, DOMAIN, host_only=False, path="/", secure=True, expires=None)])
    with pytest.raises(TypeError):
        jar[name] = "x"  # ty: ignore[invalid-assignment]
    with pytest.raises(AttributeError):
        jar.cookies()[0].value = "x"  # ty: ignore[invalid-assignment]


@pytest.mark.parametrize(
    "domain", ["", ".", "com", ".com", "*.example.com", "exa mple.com", "example.com/x", "ex..com"]
)
def test_a_jar_needs_a_real_domain(domain: str) -> None:
    with pytest.raises(ValueError):
        Jar([], domain=domain, browser="test", store=None)


def test_a_jar_holds_one_cookie_per_name_domain_and_path() -> None:
    first = Cookie("n", "1", DOMAIN, host_only=False, path="/", secure=False, expires=None)
    with pytest.raises(ValueError):
        _jar([first, Cookie("n", "2", DOMAIN, host_only=False, path="/", secure=True, expires=None)])
    _jar([first, Cookie("n", "2", DOMAIN, host_only=True, path="/", secure=False, expires=None)])


def test_a_jar_holds_only_its_domain() -> None:
    other = Cookie("n", "v", "example.org", host_only=False, path="/", secure=False, expires=None)
    with pytest.raises(ValueError):
        _jar([other])
    lookalike = Cookie("n", "v", "notexample.com", host_only=False, path="/", secure=False, expires=None)
    with pytest.raises(ValueError):
        _jar([lookalike])


@pytest.mark.parametrize("field", ["name", "value", "path"])
@pytest.mark.parametrize(
    "bad",
    [
        "\t",
        "\n",
        "\r",
        "\x00",
        # A lone surrogate cannot be written as UTF-8: netscape_file would raise UnicodeEncodeError,
        # whose args hold the whole file text, values included.
        "\ud800",
    ],
)
def test_a_cookie_cannot_hold_a_line_break(field: str, bad: str) -> None:
    fields = {"name": "n", "value": SECRET + "v", "path": "/"}
    fields[field] += bad
    with pytest.raises(ValueError) as raised:
        Cookie(
            fields["name"], fields["value"], DOMAIN, host_only=False, path=fields["path"], secure=False, expires=None
        )
    assert SECRET not in str(raised.value)


def test_domains_are_lower_case_without_a_leading_dot() -> None:
    jar = Jar([], domain=".Example.COM", browser="test", store=None)
    assert jar.domain == "example.com"
    with pytest.raises(ValueError):
        Cookie("n", "v", ".example.com", host_only=False, path="/", secure=False, expires=None)
