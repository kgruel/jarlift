"""Chromium's AES keys: https://chromium.googlesource.com/chromium/src/+/HEAD/components/os_crypt/"""

from __future__ import annotations

import hashlib
import sys
from collections.abc import Iterator

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from . import _keyring
from ._errors import KeyringDenied

LINUX_ITERATIONS = 1
MAC_ITERATIONS = 1003
_IV = b" " * 16


def derive_key(password: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", password, b"saltysalt", iterations, 16)


_LINUX_V10_KEY = derive_key(b"peanuts", LINUX_ITERATIONS)
_LINUX_EMPTY_KEY = derive_key(b"", LINUX_ITERATIONS)  # https://crbug.com/40055416


class ChromiumKeys:
    """The keys that may decrypt one store's values. Each OS keyring is asked at most once, and only
    when no key before it decrypted a selected cookie."""

    def __init__(self, keyring_name: str) -> None:
        self._keyring_name = keyring_name
        self._passwords = _keyring.passwords(keyring_name)
        self._keyring_keys: list[bytes] = []
        self._refusal = ""

    def _from_keyring(self) -> Iterator[bytes]:
        yield from self._keyring_keys
        iterations = MAC_ITERATIONS if sys.platform == "darwin" else LINUX_ITERATIONS
        try:
            for password in self._passwords:
                key = derive_key(password, iterations)
                self._keyring_keys.append(key)
                yield key
        except Exception as error:
            self._refusal = f" ({type(error).__name__})"

    def stores_plaintext(self, version: bytes) -> bool:
        return sys.platform == "darwin" and version != b"v10"

    def candidates(self, version: bytes) -> Iterator[bytes]:
        """The keys to try, in order. Raises KeyringDenied after the last one when the value needed a
        keyring password and there was none."""
        on_linux = sys.platform != "darwin"
        if on_linux and version == b"v10":
            yield from (_LINUX_V10_KEY, _LINUX_EMPTY_KEY)
            return
        if on_linux and version != b"v11":
            return
        yield from self._from_keyring()
        if on_linux:
            yield _LINUX_EMPTY_KEY
        if not self._keyring_keys:
            raise KeyringDenied(
                f"the OS keyring gave no '{self._keyring_name} Safe Storage' password{self._refusal}"
            ) from None


def aes_cbc_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    decryptor = Cipher(algorithms.AES(key), modes.CBC(_IV)).decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()
