"""The one module that imports yt-dlp.

jarlift takes from yt-dlp what it knows about browsers: where each keeps its profiles, how
Chromium derives its keys from the OS keyring, AES-CBC, and Safari's binary format. Several of
these names are private, so yt-dlp is pinned to one release. tests/test_ratchets.py lists every
name read here, and tests/test_ytdlp_contract.py checks them against the pin.

yt-dlp is handed a logger that discards everything: its debug lines can hold raw file bytes.
"""

from __future__ import annotations

import functools
import http.cookiejar
import struct
import sys
from dataclasses import dataclass

from yt_dlp import aes, cookies

from ._errors import KeyringDenied, StoreUnreadable

CHROMIUM_BROWSERS = frozenset(cookies.CHROMIUM_BASED_BROWSERS)
SUPPORTED_BROWSERS = frozenset(cookies.SUPPORTED_BROWSERS)
_IV = b" " * 16


class _Logger:
    """A yt-dlp logger that keeps only the count of warnings."""

    def __init__(self) -> None:
        self.warnings = 0

    def debug(self, message: str, only_once: bool = False) -> None:
        pass

    info = error = debug

    def warning(self, message: str, only_once: bool = False) -> None:
        self.warnings += 1


@dataclass(frozen=True)
class ChromiumLayout:
    browser_dir: str
    keyring_name: str
    supports_profiles: bool


def chromium_layout(browser: str) -> ChromiumLayout:
    settings = cookies._get_chromium_based_browser_settings(browser)
    return ChromiumLayout(settings["browser_dir"], settings["keyring_name"], settings["supports_profiles"])


def firefox_roots() -> list[str]:
    return list(cookies._firefox_browser_dirs())


class ChromiumKeys:
    """The AES keys for one Chromium store, from yt-dlp's decryptor for this platform.

    yt-dlp's own `decrypt` cannot report a wrong key: its PKCS#7 unpad does not validate. So
    jarlift takes the derived keys and decrypts with its own checks (`_browsers.py`). The OS
    keyring is asked at most once, and only when a selected cookie needs it: the decryptor is
    built on first need, because yt-dlp's macOS decryptor asks the Keychain when it is built.
    """

    def __init__(self, browser_dir: str, keyring_name: str, meta_version: int) -> None:
        self._browser_dir = browser_dir
        self._keyring_name = keyring_name
        self._meta_version = meta_version

    @functools.cached_property
    def _decryptor(self) -> object:
        return cookies.get_cookie_decryptor(
            self._browser_dir, self._keyring_name, _Logger(), meta_version=self._meta_version
        )

    def for_version(self, version: bytes) -> tuple[bytes, ...] | None:
        """The keys to try, in order, for a value with this 3-byte prefix. None means the value
        is stored as plaintext (macOS, any prefix but v10). An empty tuple means no key fits."""
        if sys.platform == "darwin" and version != b"v10":
            return None
        decryptor = self._decryptor
        if isinstance(decryptor, cookies.LinuxChromeCookieDecryptor):
            if version == b"v10":
                return (decryptor._v10_key, decryptor._empty_key)
            if version == b"v11":
                try:
                    key = decryptor._v11_key
                except Exception as error:
                    raise KeyringDenied(
                        f"the OS keyring failed ({type(error).__name__}) while reading the v11 key"
                    ) from None
                if key is None:
                    raise KeyringDenied("the OS keyring gave no key for v11 cookies")
                return (key, decryptor._empty_key)
            return ()
        if isinstance(decryptor, cookies.MacChromeCookieDecryptor):
            if decryptor._v10_key is None:
                raise KeyringDenied("the macOS Keychain gave no Safe Storage password for v10 cookies")
            return (decryptor._v10_key,)
        return ()


def aes_cbc_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    return aes.aes_cbc_decrypt_bytes(ciphertext, key, _IV)


@dataclass(frozen=True)
class SafariRecord:
    domain: str
    name: str
    value: str
    path: str
    secure: bool
    expires: int | None


class _InFileOrder:
    """Takes yt-dlp's parsed cookies in file order. A CookieJar would nest them by domain and
    path. A later record for the same domain, path and name replaces an earlier one in place, as
    it does in a CookieJar."""

    def __init__(self) -> None:
        self.cookies: dict[tuple[str, str, str], http.cookiejar.Cookie] = {}

    def set_cookie(self, cookie: http.cookiejar.Cookie) -> None:
        self.cookies[(cookie.domain, cookie.path, cookie.name)] = cookie


def parse_safari(data: bytes) -> tuple[list[SafariRecord], int]:
    """Parse `Cookies.binarycookies`. Return the records in file order and the number yt-dlp
    skipped because their text was not UTF-8. A file that does not parse raises StoreUnreadable."""
    logger = _Logger()
    found = _InFileOrder()
    try:
        cookies.parse_safari_cookies(data, jar=found, logger=logger)
    except (cookies.ParserError, struct.error, ArithmeticError, ValueError):
        raise StoreUnreadable("Safari's cookie file does not parse") from None
    records = [
        SafariRecord(c.domain, c.name, c.value or "", c.path, bool(c.secure), c.expires) for c in found.cookies.values()
    ]
    return records, logger.warnings
