"""Synthetic browser cookie stores, built the way each browser writes them.

Chromium encryption is done with `cryptography`, not yt-dlp, so the tests do not check yt-dlp
against itself. Nothing here reads a real browser profile.
"""

from __future__ import annotations

import hashlib
import sqlite3
import struct
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

WINDOWS_EPOCH_OFFSET = 11644473600  # seconds from 1601-01-01 to 1970-01-01
MAC_EPOCH_OFFSET = 978307200  # seconds from 1970-01-01 to 2001-01-01
V11_PASSWORD = b"jarlift-test-keyring-password"


def chromium_key(password: bytes) -> bytes:
    """The Linux Chromium key derivation: PBKDF2-SHA1, salt `saltysalt`, one iteration, 16 bytes."""
    return hashlib.pbkdf2_hmac("sha1", password, b"saltysalt", 1, 16)


V10_KEY = chromium_key(b"peanuts")
MAC_PASSWORD = b"jarlift-test-keychain-password"
MAC_KEY = hashlib.pbkdf2_hmac("sha1", MAC_PASSWORD, b"saltysalt", 1003, 16)  # macOS: 1003 iterations
V11_KEY = chromium_key(V11_PASSWORD)
WRONG_KEY = chromium_key(b"not-the-key")


def aes_cbc(key: bytes, plaintext: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    data = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(b" " * 16)).encryptor()
    return encryptor.update(data) + encryptor.finalize()


@dataclass(frozen=True)
class Row:
    """One cookie row. `scheme` says how the value is stored.

    plain: in the `value` column. v10 and v11: encrypted with the Linux v10 or v11 key.
    wrong-key: v10 under a key Chromium never used. v99: an unknown version prefix.
    truncated: v10 with a ciphertext that is not a whole number of AES blocks.
    other-host: v10 under the right key, but from meta version 24 its domain hash is another host's.
    mac: v10 under the macOS key derived from MAC_PASSWORD.
    legacy: the plaintext itself in `encrypted_value`, as macOS reads any value without a v10 prefix.
    """

    host_key: str
    name: str
    value: str
    path: str = "/"
    expires: int | None = None
    secure: bool = False
    scheme: str = "v10"


def store_order(written: Iterable[Row]) -> list[Row]:
    """The rows a store holds after these writes, in creation order. The stores below give an
    overwritten cookie a new creation time, so it moves to the end."""
    final: dict[tuple[str, str, str], Row] = {}
    for row in written:
        key = (row.host_key, row.name, row.path)
        final.pop(key, None)
        final[key] = row
    return list(final.values())


def encrypt(row: Row, meta_version: int) -> tuple[str, bytes]:
    plaintext = row.value.encode()
    if meta_version >= 24:
        hashed = "other.invalid" if row.scheme == "other-host" else row.host_key
        plaintext = hashlib.sha256(hashed.encode()).digest() + plaintext
    match row.scheme:
        case "plain":
            return row.value, b""
        case "v10" | "other-host":
            return "", b"v10" + aes_cbc(V10_KEY, plaintext)
        case "v11":
            return "", b"v11" + aes_cbc(V11_KEY, plaintext)
        case "mac":
            return "", b"v10" + aes_cbc(MAC_KEY, plaintext)
        case "legacy":
            return "", row.value.encode()
        case "wrong-key":
            return "", b"v10" + aes_cbc(WRONG_KEY, plaintext)
        case "v99":
            return "", b"v99" + aes_cbc(V10_KEY, plaintext)
        case "truncated":
            return "", b"v10" + aes_cbc(V10_KEY, plaintext)[:-3]
    raise ValueError(row.scheme)


CHROMIUM_SCHEMA = """
CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
CREATE TABLE cookies(
    creation_utc INTEGER NOT NULL,
    host_key TEXT NOT NULL,
    top_frame_site_key TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    value TEXT NOT NULL,
    encrypted_value BLOB NOT NULL DEFAULT x'',
    path TEXT NOT NULL,
    expires_utc INTEGER NOT NULL,
    is_secure INTEGER NOT NULL,
    is_httponly INTEGER NOT NULL DEFAULT 0,
    last_access_utc INTEGER NOT NULL DEFAULT 0,
    UNIQUE (host_key, top_frame_site_key, name, path)
);
"""


class ChromiumStore:
    """A Chromium profile directory with a `Cookies` database in WAL mode.

    The writer connection stays open and never checkpoints by itself, as a running browser's
    does, so rows written after `checkpoint()` live only in `Cookies-wal` until the next one.
    """

    def __init__(self, profile: Path, *, meta_version: int = 24, network: bool = True) -> None:
        self.profile = profile
        self.meta_version = meta_version
        directory = profile / "Network" if network else profile
        directory.mkdir(parents=True, exist_ok=True)
        self.db = directory / "Cookies"
        self.conn = sqlite3.connect(self.db, isolation_level=None)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA wal_autocheckpoint=0")
        self.conn.executescript(CHROMIUM_SCHEMA)
        self.conn.execute("INSERT INTO meta VALUES ('version', ?)", (str(meta_version),))
        self._clock = 13_300_000_000_000_000

    def put(self, row: Row, *, top_frame_site_key: str = "") -> None:
        value, encrypted = encrypt(row, self.meta_version)
        expires = 0 if row.expires is None else (row.expires + WINDOWS_EPOCH_OFFSET) * 1_000_000
        self._clock += 1
        self.conn.execute(
            "INSERT OR REPLACE INTO cookies (creation_utc, host_key, top_frame_site_key, name, value,"
            " encrypted_value, path, expires_utc, is_secure) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                self._clock,
                row.host_key,
                top_frame_site_key,
                row.name,
                value,
                encrypted,
                row.path,
                expires,
                int(row.secure),
            ),
        )

    def put_all(self, rows: Iterable[Row]) -> ChromiumStore:
        for row in rows:
            self.put(row)
        return self

    def delete(self, host_key: str, name: str, path: str = "/") -> None:
        self.conn.execute("DELETE FROM cookies WHERE host_key = ? AND name = ? AND path = ?", (host_key, name, path))

    def checkpoint(self) -> None:
        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def close(self) -> None:
        self.conn.close()


FIREFOX_SCHEMA = """
CREATE TABLE moz_cookies(
    id INTEGER PRIMARY KEY,
    originAttributes TEXT NOT NULL DEFAULT '',
    name TEXT,
    value TEXT,
    host TEXT,
    path TEXT,
    expiry INTEGER,
    lastAccessed INTEGER,
    creationTime INTEGER,
    isSecure INTEGER,
    isHttpOnly INTEGER,
    CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes)
);
"""


class FirefoxStore:
    """A Firefox profile directory with `cookies.sqlite` in WAL mode, schema version 17."""

    def __init__(self, profile: Path, *, schema_version: int = 17) -> None:
        self.profile = profile
        self.schema_version = schema_version
        profile.mkdir(parents=True, exist_ok=True)
        self.db = profile / "cookies.sqlite"
        self.conn = sqlite3.connect(self.db, isolation_level=None)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA wal_autocheckpoint=0")
        self.conn.executescript(FIREFOX_SCHEMA)
        self.conn.execute(f"PRAGMA user_version={schema_version}")
        self._clock = 1_700_000_000_000_000

    def put(self, row: Row, *, origin_attributes: str = "") -> None:
        # Firefox has no session-cookie marker in the store; a far expiry stands in for one.
        expires = 2**31 if row.expires is None else row.expires
        if self.schema_version >= 16:
            expires *= 1000
        self._clock += 1
        self.conn.execute(
            "INSERT OR REPLACE INTO moz_cookies (originAttributes, name, value, host, path, expiry,"
            " creationTime, isSecure) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (origin_attributes, row.name, row.value, row.host_key, row.path, expires, self._clock, int(row.secure)),
        )

    def put_all(self, rows: Iterable[Row]) -> FirefoxStore:
        for row in rows:
            self.put(row)
        return self

    def delete(self, host_key: str, name: str, path: str = "/") -> None:
        self.conn.execute(
            "DELETE FROM moz_cookies WHERE host = ? AND name = ? AND path = ? AND originAttributes = ''",
            (host_key, name, path),
        )

    def checkpoint(self) -> None:
        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def close(self) -> None:
        self.conn.close()


def binarycookies(rows: Iterable[Row], *, raw: dict[int, bytes] | None = None) -> bytes:
    """A Safari `Cookies.binarycookies` file with one page.

    `raw` replaces the value bytes of the row at that index, to plant bytes that are not UTF-8.
    """
    records = []
    for index, row in enumerate(rows):
        value = (raw or {}).get(index, row.value.encode())
        strings = [row.host_key.encode(), row.name.encode(), row.path.encode(), value]
        head = 56
        offsets, body = [], b""
        for s in strings:
            offsets.append(head + len(body))
            body += s + b"\x00"
        expiry = float((row.expires if row.expires is not None else 2**31) - MAC_EPOCH_OFFSET)
        record = struct.pack(
            "<IIIIIIII8sdd",
            head + len(body),
            0,
            1 if row.secure else 0,
            0,
            *offsets,
            b"\x00" * 8,
            expiry,
            0.0,
        )
        records.append(record + body)
    count = len(records)
    page = b"\x00\x00\x01\x00" + struct.pack("<I", count)
    first = len(page) + 4 * count + 4
    offsets, at = [], first
    for record in records:
        offsets.append(at)
        at += len(record)
    page += b"".join(struct.pack("<I", o) for o in offsets) + b"\x00" * 4 + b"".join(records)
    return b"cook" + struct.pack(">I", 1) + struct.pack(">I", len(page)) + page + b"\x00" * 8
