from __future__ import annotations

from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from strategies import DOMAIN, LEAK_MARKER, PATHS, REQUEST_HOSTS, cookies, marked_values, names

from jarlift import AmbiguousCookie, Cookie, Jar

NOW = 2_000_000_000


def _key(c: Cookie) -> tuple[str, str, bool, str]:
    return (c.name, c.domain, c.host_only, c.path)


unique_cookies = st.lists(cookies(), max_size=12, unique_by=_key)
clashing_names = st.lists(cookies(names=st.sampled_from(["sid", "tok"])), max_size=6, unique_by=_key)


def _jar(items: list[Cookie]) -> Jar:
    return Jar(items, domain=DOMAIN, browser="test", store=None)


def _domain_match(host: str, cookie: Cookie) -> bool:  # RFC 6265 5.1.3 and 5.4 step 1
    if cookie.host_only:
        return host == cookie.domain
    return host == cookie.domain or host.endswith("." + cookie.domain)


def _path_match(request: str, cookie_path: str) -> bool:  # RFC 6265 5.1.4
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
    v4 = str(address)
    host, netloc = (f"::ffff:{v4}", f"[::ffff:{v4}]") if mapped else (v4, v4)
    suffix = ".".join(v4.split(".")[-labels:])
    wide = Cookie("sid", LEAK_MARKER, suffix, host_only=False, path="/", secure=False, expires=None)
    assert _jar_for(suffix, [wide]).header(f"https://{netloc}/", now=NOW) == ""
    exact = Cookie("sid", LEAK_MARKER, v4, host_only=False, path="/", secure=False, expires=None)
    with pytest.raises(ValueError):
        _jar_for(suffix, [exact])
    assert _jar_for(v4, [exact]).header(f"https://{v4}/", now=NOW) == f"sid={LEAK_MARKER}"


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
    assert not any(LEAK_MARKER in text for text in shown)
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
            assert LEAK_MARKER not in str(raised.value)
    with pytest.raises(KeyError):
        jar["\x00absent"]


@given(first=clashing_names, second=clashing_names, same=st.booleans())
def test_equality_compares_cookies_in_order(first: list[Cookie], second: list[Cookie], same: bool) -> None:
    a, b = _jar(first), _jar(first if same else second)
    assert a == a
    assert (a == b) == (a.cookies() == b.cookies())
    plain = {c.name: c.value for c in first}
    ambiguous = len(plain) < len(first)
    assert (a == plain) == (not ambiguous)
    assert (plain == a) == (not ambiguous)


@given(name=names, value=marked_values)
def test_a_jar_is_read_only(name: str, value: str) -> None:
    jar: Any = _jar([Cookie(name, value, DOMAIN, host_only=False, path="/", secure=True, expires=None)])
    with pytest.raises(TypeError):
        jar[name] = "x"
    with pytest.raises(AttributeError):
        jar.cookies()[0].value = "x"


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
        pytest.param("\t", id="tab"),
        pytest.param("\n", id="LF"),
        pytest.param("\r", id="CR"),
        pytest.param("\x00", id="NUL"),
        pytest.param("\ud800", id="lone surrogate"),
    ],
)
def test_a_cookie_refuses_a_forbidden_character(field: str, bad: str) -> None:
    fields = {"name": "n", "value": LEAK_MARKER + "v", "path": "/"}
    fields[field] += bad
    with pytest.raises(ValueError) as raised:
        Cookie(
            fields["name"], fields["value"], DOMAIN, host_only=False, path=fields["path"], secure=False, expires=None
        )
    assert LEAK_MARKER not in str(raised.value)


def test_utf8_cannot_write_a_lone_surrogate_and_its_error_holds_the_whole_text() -> None:
    file_text = f"sid\t{LEAK_MARKER}a\ntok\tb\ud800\n"
    with pytest.raises(UnicodeEncodeError) as raised:
        file_text.encode("utf-8")
    assert LEAK_MARKER in str(raised.value.args)


def test_a_domain_is_at_most_253_characters() -> None:  # RFC 1035 section 2.3.4
    longest = "a" * 61 + ("." + "a" * 63) * 3
    assert len(longest) == 253
    assert Jar([], domain=longest, browser="test", store=None).domain == longest
    with pytest.raises(ValueError):
        Jar([], domain="a" + longest, browser="test", store=None)


def test_domains_are_lower_case_without_a_leading_dot() -> None:
    jar = Jar([], domain=".Example.COM", browser="test", store=None)
    assert jar.domain == "example.com"
    with pytest.raises(ValueError):
        Cookie("n", "v", ".example.com", host_only=False, path="/", secure=False, expires=None)
