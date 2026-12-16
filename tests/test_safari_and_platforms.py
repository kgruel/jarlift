"""Safari's binary store (parsed by yt-dlp), and the platform and argument refusals."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from stores import Row, binarycookies
from strategies import DOMAIN, SECRET

from jarlift import FullDiskAccessDenied, PermissionDenied, Undecryptable, Unsupported, read

pytestmark = pytest.mark.xfail(strict=True, reason="read() is a stub until the store commit")

ROWS = [
    Row("." + DOMAIN, "sid", SECRET + "a", secure=True, expires=2_000_000_000),
    Row("www." + DOMAIN, "tok", SECRET + "b", path="/a"),
    Row(".example.org", "other", SECRET + "c"),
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
    assert dict(jar) == {"sid": SECRET + "a", "tok": SECRET + "b"}
    sid = jar.cookies()[0]
    assert (sid.domain, sid.host_only, sid.secure, sid.expires) == (DOMAIN, False, True, 2_000_000_000)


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
    """yt-dlp skips such a record with a warning and cannot say which domain it was for."""
    path = _write(tmp_path / "Cookies.binarycookies", binarycookies(ROWS, raw={2: b"\xff\xfe" + SECRET.encode()}))
    with pytest.raises(Undecryptable) as raised:
        read("safari", domain=DOMAIN, profile=path)
    assert SECRET not in str(raised.value)


def test_safari_is_macos_only(tmp_path: Path) -> None:
    with pytest.raises(Unsupported):
        read("safari", domain=DOMAIN, profile=tmp_path / "Cookies.binarycookies")


@pytest.mark.parametrize("platform", ["win32", "cygwin", "freebsd14", "emscripten"])
@pytest.mark.parametrize("browser", ["chrome", "firefox", "safari", "edge"])
def test_other_platforms_are_unsupported(monkeypatch: pytest.MonkeyPatch, platform: str, browser: str) -> None:
    monkeypatch.setattr(sys, "platform", platform)
    with pytest.raises(Unsupported):
        read(browser, domain=DOMAIN)  # ty: ignore[invalid-argument-type]


def test_an_unknown_browser_is_unsupported() -> None:
    with pytest.raises(Unsupported):
        read("netscape", domain=DOMAIN)  # ty: ignore[invalid-argument-type]


@pytest.mark.parametrize("domain", ["", "com", "*", ".", "*.example.com"])
def test_there_is_no_read_without_a_domain(domain: str) -> None:
    with pytest.raises(ValueError):
        read("chrome", domain=domain)


def test_names_is_a_collection_of_names() -> None:
    with pytest.raises(TypeError):
        read("chrome", domain=DOMAIN, names="sid")
    with pytest.raises(ValueError):
        read("chrome", domain=DOMAIN, names=[])
