"""yt-dlp as an oracle, for the tests only: jarlift's paths, keyring commands, keys and Safari parser
agree with the locked release. After `uv lock --upgrade-package yt-dlp`, a failure here names what
yt-dlp learned about a browser."""

from __future__ import annotations

import struct
import subprocess
import sys
from collections.abc import Callable, Iterator
from typing import get_args

import pytest
import yt_dlp.cookies as ytdlp
from hypothesis import given
from hypothesis import strategies as st

import jarlift
from jarlift import _crypt, _keyring, _paths, _safari

PLATFORMS = ["darwin", "linux"]
CHROMIUM = sorted(ytdlp.CHROMIUM_BASED_BROWSERS)


class CountingLogger:
    def __init__(self) -> None:
        self.warnings = 0

    def debug(self, message: str, only_once: bool = False) -> None: ...

    info = error = debug

    def warning(self, message: str, only_once: bool = False) -> None:
        self.warnings += 1


def test_the_browser_names() -> None:
    assert set(get_args(jarlift.Browser)) == _paths.SUPPORTED_BROWSERS == ytdlp.SUPPORTED_BROWSERS
    assert _paths.CHROMIUM_BROWSERS == ytdlp.CHROMIUM_BASED_BROWSERS


@pytest.mark.parametrize("platform", PLATFORMS)
def test_the_store_paths_and_keyring_names(monkeypatch: pytest.MonkeyPatch, platform: str) -> None:
    monkeypatch.setattr(sys, "platform", platform)
    for browser in CHROMIUM:
        assert vars(_paths.chromium_layout(browser)) == ytdlp._get_chromium_based_browser_settings(browser)
    assert _paths.firefox_roots() == list(ytdlp._firefox_browser_dirs())


@pytest.fixture
def commands(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """Every command jarlift or yt-dlp would run. Each one answers `answer`."""
    ran: list[list[str]] = []

    def run(command: tuple[str, ...], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        ran.append(list(command))
        return subprocess.CompletedProcess(command, 0, b"answer\n")

    def popen_run(command: list[str], *, text: bool = False, **kwargs: object) -> tuple[str | bytes, None, int]:
        ran.append(list(command))
        return "answer\n" if text else b"answer\n", None, 0

    monkeypatch.setattr(_keyring.subprocess, "run", run)
    monkeypatch.setattr(ytdlp.Popen, "run", popen_run)
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    return ran


@pytest.mark.parametrize(
    ("ours", "theirs"),
    [
        (_keyring._keychain, lambda name: ytdlp._get_mac_keyring_password(name, CountingLogger())),
        (
            _keyring._kwallet,
            lambda name: ytdlp._get_kwallet_password(name, ytdlp._LinuxKeyring.KWALLET6, CountingLogger()),
        ),
    ],
    ids=["keychain", "kwallet"],
)
def test_the_keyring_commands(
    commands: list[list[str]], ours: Callable[[str], Iterator[bytes]], theirs: Callable[[str], bytes | None]
) -> None:
    assert [*ours("Chrome")] == [theirs("Chrome")] == [b"answer"]
    half = len(commands) // 2
    mine = [[command[0].removeprefix("/usr/bin/"), *command[1:]] for command in commands[:half]]
    assert mine == commands[half:] and mine


@given(st.binary(max_size=40))
def test_the_derived_keys(password: bytes) -> None:
    linux, mac = ytdlp.LinuxChromeCookieDecryptor, ytdlp.MacChromeCookieDecryptor
    assert _crypt.derive_key(password, _crypt.LINUX_ITERATIONS) == linux.derive_key(password)
    assert _crypt.derive_key(password, _crypt.MAC_ITERATIONS) == mac.derive_key(password)


def test_the_fixed_linux_keys() -> None:
    decryptor = ytdlp.LinuxChromeCookieDecryptor("Chrome", CountingLogger())
    assert (_crypt._LINUX_V10_KEY, _crypt._LINUX_EMPTY_KEY) == (decryptor._v10_key, decryptor._empty_key)


FIELDS = st.text(st.characters(exclude_characters="\0", exclude_categories=["Cs"]), max_size=12).map(
    str.encode
) | st.binary(max_size=6).map(lambda raw: raw.replace(b"\0", b""))


VALID_DATES = st.floats(-6e10, 2.5e11)  # seconds from 2001: the years 100 to 9923


@st.composite
def safari_stores(draw: st.DrawFn) -> bytes:
    """Up to three pages, where `stores.binarycookies` writes one. Every date is a valid one."""
    pages = []
    for _ in range(draw(st.integers(0, 3))):
        records = []
        for _ in range(draw(st.integers(0, 4))):
            starts, body = [], b""
            for raw in (draw(FIELDS) for _ in range(4)):
                starts.append(56 + len(body))
                body += raw + b"\0"
            flags, expiry, creation = draw(st.integers(0, 5)), draw(VALID_DATES), draw(VALID_DATES)
            records.append(struct.pack("<IIIIIIII8xdd", 56 + len(body), 0, flags, 0, *starts, expiry, creation) + body)
        starts, at = [], 12 + 4 * len(records)
        for record in records:
            starts.append(at)
            at += len(record)
        head = b"\0\0\1\0" + struct.pack(f"<{len(starts) + 2}I", len(starts), *starts, 0)
        pages.append(head + b"".join(records))
    return b"cook" + struct.pack(f">{len(pages) + 1}I", len(pages), *map(len, pages)) + b"".join(pages) + b"checksum"


Key = tuple[str, str, str]
Fields = tuple[str, bool, int]


def _by_jarlift(data: bytes) -> dict[Key, Fields | None] | None:
    """By domain, path and name. None in place of a record with a field that is not UTF-8."""
    try:
        records = _safari.parse_safari(data)
    except jarlift.StoreUnreadable:
        return None
    found: dict[Key, Fields | None] = {}
    for r in records:
        name, path, value = (raw.decode("utf-8", "surrogateescape") for raw in (r.name, r.path, r.value))
        readable = not any("\udc80" <= c <= "\udcff" for c in name + path + value)
        found[(r.domain, path, name)] = (value, r.secure, r.expires) if readable else None
    return found


def _by_ytdlp(data: bytes) -> tuple[dict[Key, Fields], int] | None:
    """What yt-dlp finds, and how many records it skipped because a field is not UTF-8."""

    class Found(dict):
        def set_cookie(self, cookie: ytdlp.http.cookiejar.Cookie) -> None:
            self[(cookie.domain, cookie.path, cookie.name)] = (cookie.value or "", bool(cookie.secure), cookie.expires)

    found, logger = Found(), CountingLogger()
    try:
        ytdlp.parse_safari_cookies(data, jar=found, logger=logger)
    except (ytdlp.ParserError, struct.error, ArithmeticError, ValueError):
        return None
    return dict(found), logger.warnings


def _assert_no_cookie_ytdlp_would_not_give(
    ours: dict[Key, Fields | None], theirs: tuple[dict[Key, Fields], int]
) -> None:
    cookies, skipped = theirs
    assert {key: cookies.get(key) for key, fields in ours.items() if fields} == {k: f for k, f in ours.items() if f}
    assert cookies.keys() <= ours.keys()
    assert skipped or ours == cookies


@given(safari_stores())
def test_a_safari_store(data: bytes) -> None:
    ours, theirs = _by_jarlift(data), _by_ytdlp(data)
    assert theirs is not None
    if ours is None:
        assert theirs[1], "jarlift refuses a well-formed store only for a domain that is not UTF-8"
    else:
        _assert_no_cookie_ytdlp_would_not_give(ours, theirs)


@given(safari_stores(), st.data())
def test_a_damaged_safari_store_never_gives_a_jar_ytdlp_would_not(data: bytes, draw: st.DataObject) -> None:
    at = draw.draw(st.integers(0, len(data) - 1))
    damaged = data[:at] + bytes([draw.draw(st.integers(0, 255))]) + data[at + 1 :]
    ours, theirs = _by_jarlift(damaged), _by_ytdlp(damaged)
    if ours is not None:
        assert theirs is not None
        _assert_no_cookie_ytdlp_would_not_give(ours, theirs)


@given(st.floats(), st.floats())
def test_a_safari_store_with_any_two_dates(expiry: float, creation: float) -> None:
    texts = b"a\0b\0c\0d\0"
    record = struct.pack("<IIIIIIII8xdd", 56 + len(texts), 0, 0, 0, 56, 58, 60, 62, expiry, creation) + texts
    page = b"\0\0\1\0" + struct.pack("<III", 1, 16, 0) + record
    data = b"cook" + struct.pack(">II", 1, len(page)) + page
    theirs = _by_ytdlp(data)
    assert _by_jarlift(data) == (theirs and theirs[0])
