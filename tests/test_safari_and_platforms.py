from __future__ import annotations

import os
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from stores import MAC_EPOCH_OFFSET, Row, binarycookies
from strategies import DOMAIN, LEAK_MARKER

from jarlift import (
    Browser,
    FullDiskAccessDenied,
    PermissionDenied,
    StoreUnreadable,
    Undecryptable,
    Unsupported,
    read,
)

ROWS = [
    Row("." + DOMAIN, "sid", LEAK_MARKER + "a", secure=True, expires=2_000_000_000),
    Row("www." + DOMAIN, "tok", LEAK_MARKER + "b", path="/a"),
    Row(".example.org", "other", LEAK_MARKER + "c"),
]


@pytest.fixture
def macos(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")


def _write(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o600)
    return path


def test_safari_reads_the_domain(macos: None, tmp_path: Path) -> None:
    path = _write(tmp_path / "Cookies.binarycookies", binarycookies(ROWS))
    jar = read("safari", domain=DOMAIN, profile=path)
    assert dict(jar) == {"sid": LEAK_MARKER + "a", "tok": LEAK_MARKER + "b"}
    sid = jar.cookies()[0]
    assert (sid.domain, sid.host_only, sid.secure, sid.expires) == (DOMAIN, False, True, 2_000_000_000)


@given(hosts=st.lists(st.sampled_from(["." + DOMAIN, "www." + DOMAIN, "a.www." + DOMAIN]), max_size=8))
def test_safari_keeps_the_file_order(macos: None, hosts: list[str]) -> None:
    rows = [Row(host, f"n{index}", "v") for index, host in enumerate(hosts)]
    with tempfile.TemporaryDirectory() as scratch:
        path = _write(Path(scratch) / "Cookies.binarycookies", binarycookies(rows))
        jar = read("safari", domain=DOMAIN, profile=path)
    assert [c.name for c in jar.cookies()] == [r.name for r in rows]


def test_a_later_safari_record_replaces_an_earlier_one_in_place(macos: None, tmp_path: Path) -> None:
    rows = [Row("." + DOMAIN, "sid", "old"), Row("." + DOMAIN, "tok", "t"), Row("." + DOMAIN, "sid", "new")]
    path = _write(tmp_path / "Cookies.binarycookies", binarycookies(rows))
    jar = read("safari", domain=DOMAIN, profile=path)
    assert [(c.name, c.value) for c in jar.cookies()] == [("sid", "new"), ("tok", "t")]


def test_safari_finds_its_default_store(macos: None, sandbox: Path) -> None:
    _write(
        sandbox
        / "Library"
        / "Containers"
        / "com.apple.Safari"
        / "Data"
        / "Library"
        / "Cookies"
        / "Cookies.binarycookies",
        binarycookies(ROWS),
    )
    assert set(read("safari", domain=DOMAIN)) == {"sid", "tok"}


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any file")
def test_safari_without_full_disk_access_is_a_typed_error(macos: None, tmp_path: Path) -> None:
    path = _write(tmp_path / "Cookies.binarycookies", binarycookies(ROWS))
    path.chmod(0)
    with pytest.raises(FullDiskAccessDenied) as raised:
        read("safari", domain=DOMAIN, profile=path)
    assert isinstance(raised.value, PermissionDenied)
    assert "Full Disk Access" in str(raised.value)


def test_a_safari_record_that_does_not_decode_refuses_the_jar(macos: None, tmp_path: Path) -> None:
    path = _write(
        tmp_path / "Cookies.binarycookies",
        binarycookies(ROWS, value_bytes_by_row={2: b"\xff\xfe" + LEAK_MARKER.encode()}),
    )
    with pytest.raises(Undecryptable) as raised:
        read("safari", domain=DOMAIN, profile=path)
    assert LEAK_MARKER not in str(raised.value)


@pytest.mark.parametrize("damaged", [1e300, -1e300, float("inf"), float("nan")])
@pytest.mark.parametrize("which", ["expiry", "creation"])
def test_a_safari_date_no_calendar_holds_refuses_the_store(
    macos: None, tmp_path: Path, which: str, damaged: float
) -> None:
    expired = 1_000_000_000
    data = binarycookies([Row("." + DOMAIN, "sid", LEAK_MARKER, expires=expired)])
    dates = struct.pack("<dd", expired - MAC_EPOCH_OFFSET, 0.0)
    assert data.count(dates) == 1
    broken = (damaged, 0.0) if which == "expiry" else (expired - MAC_EPOCH_OFFSET, damaged)
    path = _write(tmp_path / "Cookies.binarycookies", data.replace(dates, struct.pack("<dd", *broken)))
    with pytest.raises(StoreUnreadable):
        read("safari", domain=DOMAIN, profile=path)


@pytest.mark.xfail(strict=True, reason="one record that is not UTF-8 refuses every domain")
@pytest.mark.parametrize("names", [None, {"sid", "tok"}])
def test_a_safari_record_that_is_not_utf8_is_ignored_when_it_is_not_selected(
    macos: None, tmp_path: Path, names: set[str] | None
) -> None:
    other = Row("." + DOMAIN, "unasked", "x") if names else Row(".example.org", "sid", "x")
    data = binarycookies([*ROWS, other], value_bytes_by_row={3: b"\xff\xfe"})
    path = _write(tmp_path / "Cookies.binarycookies", data)
    assert set(read("safari", domain=DOMAIN, names=names, profile=path)) == {"sid", "tok"}


@pytest.mark.xfail(strict=True, reason="one record that is not UTF-8 refuses every domain")
@pytest.mark.parametrize("field", [b"BAD-NAME", b"/BAD-PATH", b"BAD-VALUE"])
def test_a_selected_safari_record_that_is_not_utf8_refuses_the_jar_by_name(
    macos: None, tmp_path: Path, field: bytes
) -> None:
    data = binarycookies([*ROWS, Row("." + DOMAIN, "BAD-NAME", LEAK_MARKER + "BAD-VALUE", path="/BAD-PATH")])
    path = _write(tmp_path / "Cookies.binarycookies", data.replace(field, field[:-1] + b"\xff"))
    with pytest.raises(Undecryptable) as raised:
        read("safari", domain=DOMAIN, profile=path)
    assert [name[:7] for name in raised.value.names] == ["BAD-NAM"]
    assert LEAK_MARKER not in str(raised.value)


@pytest.mark.xfail(strict=True, reason="one record that is not UTF-8 refuses every domain")
def test_a_safari_record_whose_domain_is_not_utf8_refuses_the_store(macos: None, tmp_path: Path) -> None:
    data = binarycookies([*ROWS, Row(".BAD.example.org", "x", LEAK_MARKER)]).replace(b".BAD.", b".B\xffD.")
    path = _write(tmp_path / "Cookies.binarycookies", data)
    with pytest.raises(StoreUnreadable) as raised:
        read("safari", domain=DOMAIN, profile=path)
    assert LEAK_MARKER not in str(raised.value)


def test_safari_is_macos_only(tmp_path: Path) -> None:
    with pytest.raises(Unsupported):
        read("safari", domain=DOMAIN, profile=tmp_path / "Cookies.binarycookies")


@pytest.mark.parametrize("platform", ["win32", "cygwin", "freebsd14", "emscripten"])
@pytest.mark.parametrize("browser", ["chrome", "firefox", "safari", "edge"])
def test_other_platforms_are_unsupported(monkeypatch: pytest.MonkeyPatch, platform: str, browser: Browser) -> None:
    monkeypatch.setattr(sys, "platform", platform)
    with pytest.raises(Unsupported):
        read(browser, domain=DOMAIN)


def test_an_unknown_browser_is_unsupported() -> None:
    unknown: Any = "netscape"
    with pytest.raises(Unsupported):
        read(unknown, domain=DOMAIN)


@pytest.mark.parametrize("domain", ["", "com", "*", ".", "*.example.com"])
def test_there_is_no_read_without_a_domain(domain: str) -> None:
    with pytest.raises(ValueError):
        read("chrome", domain=domain)


def test_names_is_a_collection_of_names() -> None:
    with pytest.raises(TypeError):
        read("chrome", domain=DOMAIN, names="sid")
    with pytest.raises(ValueError):
        read("chrome", domain=DOMAIN, names=[])
