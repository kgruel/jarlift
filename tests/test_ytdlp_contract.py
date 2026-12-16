"""J4 and the pin. jarlift reads parts of yt-dlp's cookie module that are not a stable API. These
tests fail when the pin moves to a release that changes them, and say what to re-check."""

from __future__ import annotations

import hashlib
import importlib
import tomllib
from pathlib import Path
from typing import get_args

import pytest
import yt_dlp.cookies
import yt_dlp.version
from stores import V10_KEY, WRONG_KEY, ChromiumStore, FirefoxStore, Row, aes_cbc
from test_ratchets import YTDLP_PRIVATE_ATTRIBUTES, YTDLP_SURFACE

import jarlift

PYPROJECT = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text())

# J4's fixed vector, made once with `cryptography`: v10, meta version 24, host_key ".example.com".
V10_VECTOR = bytes.fromhex(
    "7631301bb654833fa6f8a731528db92d657dc37c87544a81ba7875d0681273543b4e4f25448c55e8e01c00d7710b5c6371ca01"
)


class Quiet:
    def debug(self, message: str, only_once: bool = False) -> None: ...

    info = warning = error = debug


def test_the_installed_ytdlp_is_the_pinned_release() -> None:
    (pin,) = [d for d in PYPROJECT["project"]["dependencies"] if d.startswith("yt-dlp")]
    assert pin == f"yt-dlp=={yt_dlp.version.__version__}"


def test_every_ytdlp_name_jarlift_reads_exists() -> None:
    for qualified in sorted(YTDLP_SURFACE):
        module, _, name = qualified.rpartition(".")
        assert hasattr(importlib.import_module(module), name), qualified


def test_the_decryptors_hold_the_keys_jarlift_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(yt_dlp.cookies, "_get_mac_keyring_password", lambda *args: b"keychain-password")
    mac = yt_dlp.cookies.MacChromeCookieDecryptor("Chrome", Quiet(), meta_version=24)
    linux = yt_dlp.cookies.LinuxChromeCookieDecryptor("Chrome", Quiet(), meta_version=24)
    assert mac._v10_key == hashlib.pbkdf2_hmac("sha1", b"keychain-password", b"saltysalt", 1003, 16)
    assert {"_v10_key", "_empty_key"} <= set(vars(linux))
    assert "_v11_key" in vars(yt_dlp.cookies.LinuxChromeCookieDecryptor)
    assert YTDLP_PRIVATE_ATTRIBUTES == {"_v10_key", "_v11_key", "_empty_key"}


def test_the_browser_names_are_ytdlps() -> None:
    assert set(get_args(jarlift.Browser)) == set(yt_dlp.cookies.SUPPORTED_BROWSERS)


def test_ytdlp_linux_decryptor_decrypts_a_v10_vector() -> None:
    """J4. On macOS, get_cookie_decryptor would build the Mac decryptor, so the Linux one is built
    directly. A Mac vector needs a known Keychain password; see DESIGN.md."""
    plaintext = hashlib.sha256(b".example.com").digest() + b"session-value"
    assert b"v10" + aes_cbc(V10_KEY, plaintext) == V10_VECTOR
    decryptor = yt_dlp.cookies.LinuxChromeCookieDecryptor("Chrome", Quiet(), meta_version=24)
    assert decryptor.decrypt(V10_VECTOR) == "session-value"
    assert decryptor._v10_key == V10_KEY  # jarlift reads the derived keys from these attributes
    assert decryptor._empty_key == hashlib.pbkdf2_hmac("sha1", b"", b"saltysalt", 1, 16)


def test_ytdlp_decrypt_accepts_a_wrong_key() -> None:
    """Why jarlift checks the padding and the domain hash itself: yt-dlp's PKCS#7 unpad does not
    validate, so a wrong key mostly decrypts to an empty or garbled string instead of None."""
    decryptor = yt_dlp.cookies.LinuxChromeCookieDecryptor("Chrome", Quiet(), meta_version=24)
    accepted = 0
    for index in range(50):
        host = f".host{index}.example"
        wrong = b"v10" + aes_cbc(WRONG_KEY, hashlib.sha256(host.encode()).digest() + b"value")
        accepted += decryptor.decrypt(wrong) is not None
    assert accepted > 40


def test_ytdlp_copies_the_main_file_only(tmp_path: Path) -> None:
    """Why jarlift copies Cookies-wal itself: yt-dlp misses a cookie written since the last
    checkpoint, for Chromium and for Firefox."""
    chromium = ChromiumStore(tmp_path / "chromium" / "Default").put_all([Row(".example.com", "old", "1")])
    firefox = FirefoxStore(tmp_path / "firefox" / "abcd.default").put_all([Row(".example.com", "old", "1")])
    for store in (chromium, firefox):
        store.checkpoint()
        store.put(Row(".example.com", "fresh", "2", scheme="plain"))
    try:
        from_chromium = yt_dlp.cookies.extract_cookies_from_browser("chromium", str(chromium.profile), Quiet())
        from_firefox = yt_dlp.cookies.extract_cookies_from_browser("firefox", str(firefox.profile), Quiet())
    finally:
        chromium.close()
        firefox.close()
    assert {c.name for c in from_chromium} == {"old"}
    assert {c.name for c in from_firefox} == {"old"}
