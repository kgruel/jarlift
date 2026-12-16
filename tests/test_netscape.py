"""netscape_file: the one file jarlift hands to subprocess tools. read_file: an explicit cookie file."""

from __future__ import annotations

import http.cookiejar
import os
import stat
from collections.abc import Generator
from contextlib import contextmanager, nullcontext
from pathlib import Path

import pytest
from hypothesis import example, given
from hypothesis import strategies as st
from strategies import DOMAIN, PATHS, REQUEST_HOSTS, SECRET, any_text, cookies, names
from yt_dlp.cookies import YoutubeDLCookieJar

from jarlift import Cookie, Jar, JarliftError, NoStore, StoreUnreadable, UnsafePath, netscape_file, read_file

unique_cookies = st.lists(cookies(), max_size=10, unique_by=lambda c: (c.name, c.domain, c.host_only, c.path))


def _jar(items: list[Cookie]) -> Jar:
    return Jar(items, domain=DOMAIN, browser="test", store=None)


@contextmanager
def _umask(mask: int) -> Generator[None]:
    old = os.umask(mask)
    try:
        yield
    finally:
        os.umask(old)


class Boom(Exception):
    pass


# Umasks that leave the owner's bits alone, and umasks that clear some of them, so the explicit
# chmod and fchmod after creation are what the test sees.
UMASKS = [0o000, 0o002, 0o022, 0o077, 0o177, 0o277, 0o377, 0o477, 0o777]


@given(items=unique_cookies, mask=st.sampled_from(UMASKS), fail=st.booleans())
def test_the_file_is_private_and_gone_afterwards(items: list[Cookie], mask: int, fail: bool) -> None:
    """J3. The file is 0600 in a 0700 directory whatever the umask, and both are gone on exit,
    including an exit by exception."""
    seen: list[Path] = []
    with _umask(mask), pytest.raises(Boom) if fail else nullcontext():
        with netscape_file(_jar(items)) as path:
            seen.append(path)
            info = os.lstat(path)
            assert stat.S_ISREG(info.st_mode)
            assert stat.S_IMODE(info.st_mode) == 0o600
            assert stat.S_IMODE(os.lstat(path.parent).st_mode) == 0o700
            assert info.st_uid == os.getuid()
            if fail:
                raise Boom
    assert not seen[0].exists()
    assert not seen[0].parent.exists()


def _fields(c: http.cookiejar.Cookie) -> tuple[object, ...]:
    # A session cookie is written with expiry 0, as curl writes it. http.cookiejar keeps the 0
    # (bpo-17164); yt-dlp turns it into None.
    # A nameless cookie is written with an empty name field. http.cookiejar loads it as a cookie
    # with that text as its name and no value, saves it back as the same line, and sends the same
    # header as Jar.header: the bare text.
    name, value = ("", c.name) if c.value is None else (c.name, c.value)
    domain = c.domain.removeprefix(".")
    return (name, value, domain, not c.domain_initial_dot, c.path, c.secure, c.expires or None)


def _ours(c: Cookie) -> tuple[object, ...]:
    return (c.name, c.value, c.domain, c.host_only, c.path, c.secure, c.expires)


@given(
    items=st.lists(
        cookies(names=st.one_of(st.just(""), names)),
        max_size=10,
        # http.cookiejar keys a nameless cookie by its value, so that key must be unique too.
        unique_by=(
            lambda c: (c.name, c.domain, c.host_only, c.path),
            lambda c: (c.name or c.value, c.domain, c.host_only, c.path),
        ),
    )
)
def test_stdlib_and_ytdlp_load_the_same_cookies(items: list[Cookie]) -> None:
    """The file is the Netscape format that curl, yt-dlp, gallery-dl and http.cookiejar read."""
    with netscape_file(_jar(items)) as path:
        stdlib = http.cookiejar.MozillaCookieJar()
        stdlib.load(str(path), ignore_discard=True, ignore_expires=True)
        ytdlp = YoutubeDLCookieJar(str(path))
        ytdlp.load(ignore_discard=True, ignore_expires=True)
    expected = sorted(map(_ours, items), key=repr)
    assert sorted(map(_fields, stdlib), key=repr) == expected
    assert sorted(map(_fields, ytdlp), key=repr) == expected


@given(items=unique_cookies)
def test_read_file_reads_back_what_netscape_file_wrote(items: list[Cookie]) -> None:
    with netscape_file(_jar(items)) as path:
        jar = read_file(path, domain=DOMAIN)
    assert sorted(map(_ours, jar.cookies()), key=repr) == sorted(map(_ours, items), key=repr)
    assert jar.store == path


@given(
    items=st.lists(
        cookies(names=any_text, values=any_text.map(lambda v: SECRET + v)),
        max_size=6,
        unique_by=lambda c: (c.name, c.domain, c.host_only, c.path),
    )
)
def test_read_file_reads_back_any_name_and_value(items: list[Cookie]) -> None:
    """A Cookie refuses only tab, CR, LF, NUL and lone surrogates. Every other character, U+2028,
    NEL and form feed included, comes back unchanged and does not end the line."""
    with netscape_file(_jar(items)) as path:
        jar = read_file(path, domain=DOMAIN)
    assert list(map(_ours, jar.cookies())) == list(map(_ours, items))


@pytest.mark.xfail(strict=True, reason="an expiry of 0 is written as 0, the format's session marker")
@given(
    items=st.lists(
        cookies(expiries=st.one_of(st.none(), st.sampled_from([-1, 0, 1]), st.integers(-(2**40), 2**40))),
        max_size=8,
        unique_by=lambda c: (c.name, c.domain, c.host_only, c.path),
    ),
    scheme=st.sampled_from(["http", "https"]),
    host=st.sampled_from(REQUEST_HOSTS),
    path=st.sampled_from(PATHS),
    now=st.integers(min_value=1, max_value=2**40),
)
@example(items=[Cookie("sid", SECRET, DOMAIN, False, "/", False, 0)], scheme="https", host=DOMAIN, path="/", now=100)
def test_a_tool_reading_the_file_sends_what_the_jar_sends(
    items: list[Cookie], scheme: str, host: str, path: str, now: int
) -> None:
    """Whatever the expiry, the file read back sends the same Cookie header as the jar: an
    expired cookie stays expired and a session cookie stays a session cookie."""
    url = f"{scheme}://{host}{path}"
    with netscape_file(_jar(items)) as written:
        back = read_file(written, domain=DOMAIN)
    assert back.header(url, now=now) == _jar(items).header(url, now=now)


def _write(path: Path, text: str, mode: int = 0o600) -> Path:
    path.write_text(text)
    path.chmod(mode)
    return path


LINES = "# Netscape HTTP Cookie File\n" + "\n".join(
    "\t".join(fields)
    for fields in [
        [".example.com", "TRUE", "/", "TRUE", "0", "sid", SECRET + "a"],
        ["#HttpOnly_www.example.com", "FALSE", "/a", "FALSE", "2000000000", "tok", SECRET + "b"],
        [".example.org", "TRUE", "/", "FALSE", "0", "other", SECRET + "c"],
        [".notexample.com", "TRUE", "/", "FALSE", "0", "look", SECRET + "d"],
    ]
)


def test_read_file_selects_the_domain_and_names(tmp_path: Path) -> None:
    path = _write(tmp_path / "cookies.txt", LINES + "\n")
    jar = read_file(path, domain="example.com")
    assert dict(jar) == {"sid": SECRET + "a", "tok": SECRET + "b"}
    assert jar.cookies()[1] == Cookie("tok", SECRET + "b", "www.example.com", True, "/a", False, 2000000000)
    assert dict(read_file(path, domain="example.com", names=["tok"])) == {"tok": SECRET + "b"}


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o620, 0o602, 0o610])
def test_read_file_refuses_a_file_others_can_use(tmp_path: Path, mode: int) -> None:
    path = _write(tmp_path / "cookies.txt", LINES, mode)
    with pytest.raises(UnsafePath):
        read_file(path, domain="example.com")


def test_read_file_refuses_a_symlink(tmp_path: Path) -> None:
    target = _write(tmp_path / "real.txt", LINES)
    link = tmp_path / "cookies.txt"
    link.symlink_to(target)
    with pytest.raises(UnsafePath):
        read_file(link, domain="example.com")


def test_read_file_refuses_a_fifo_without_blocking(tmp_path: Path, no_hang: None) -> None:
    fifo = tmp_path / "cookies.txt"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(UnsafePath):
        read_file(fifo, domain="example.com")


def test_read_file_names_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(NoStore):
        read_file(tmp_path / "absent.txt", domain="example.com")


@pytest.mark.parametrize(
    "line",
    [
        ".example.com\tTRUE\t/\tTRUE\t0\tsid",  # six fields
        f".example.com\tMAYBE\t/\tTRUE\t0\tsid\t{SECRET}x",
        f".example.com\tTRUE\t/\tTRUE\tsoon\tsid\t{SECRET}x",
        f"example.com\tTRUE\t/\tTRUE\t0\tsid\t{SECRET}x",  # subdomain flag without the leading dot
    ],
)
def test_read_file_refuses_a_malformed_line_without_quoting_it(tmp_path: Path, line: str) -> None:
    path = _write(tmp_path / "cookies.txt", f"# Netscape HTTP Cookie File\n{line}\n")
    with pytest.raises(StoreUnreadable) as raised:
        read_file(path, domain="example.com")
    assert "line 2" in str(raised.value)
    assert SECRET not in str(raised.value)


def test_read_file_refuses_a_cookie_listed_twice(tmp_path: Path) -> None:
    line = "\t".join([".example.com", "TRUE", "/", "FALSE", "0", "sid", SECRET + "x"])
    path = _write(tmp_path / "cookies.txt", f"{line}\n{line.upper().replace('SID', 'sid')}\n")
    with pytest.raises(StoreUnreadable) as raised:
        read_file(path, domain="example.com")
    assert SECRET not in str(raised.value)


FIELDS = [
    [".example.com", "example.com", "www.example.com", ".Example.COM", "#HttpOnly_.example.com", "", "#x"],
    ["TRUE", "FALSE", "true", ""],
    ["/", "/a", ""],
    ["TRUE", "FALSE", "x"],
    ["0", "1", "-1", "2000000000", "x", "", "99999999999999999999"],
    ["sid", "SID", "", "tok"],
    [SECRET, SECRET + "a", ""],
]
# Netscape lines of 0 to 8 fields, each field valid or a near miss, and valid lines that often
# name the same cookie twice.
near_misses = st.tuples(*(st.sampled_from(f) for f in FIELDS), st.integers(min_value=0, max_value=8)).map(
    lambda t: "\t".join((*t[:7], "extra")[: t[7]])
)
valid = st.tuples(
    st.sampled_from([(".example.com", "TRUE"), (".Example.COM", "TRUE"), ("www.example.com", "FALSE")]),
    st.sampled_from(["/", "/a"]),
    st.sampled_from(["sid", "tok"]),
).map(lambda t: "\t".join((*t[0], t[1], "FALSE", "0", t[2], SECRET)))


@given(text=st.lists(st.one_of(valid, near_misses, st.text(max_size=20)), max_size=6), crlf=st.booleans())
def test_read_file_returns_a_jar_or_a_jarlift_error(tmp_path: Path, text: list[str], crlf: bool) -> None:
    """Whatever a cookie file holds, read_file returns a Jar or raises a JarliftError, without the value."""
    path = tmp_path / "cookies.txt"
    path.unlink(missing_ok=True)
    _write(path, ("\r\n" if crlf else "\n").join(text))
    try:
        read_file(path, domain="example.com")
    except JarliftError as error:
        assert SECRET not in str(error)
