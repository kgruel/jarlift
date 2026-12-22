from __future__ import annotations

import errno
import hashlib
import os
import sqlite3
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from os import PathLike
from pathlib import Path

from ._crypt import ChromiumKeys, aes_cbc_decrypt
from ._errors import (
    AmbiguousProfile,
    FullDiskAccessDenied,
    NoStore,
    PermissionDenied,
    StoreUnreadable,
    Undecryptable,
    UnsafePath,
    Unsupported,
)
from ._files import open_owned, read_all
from ._jar import Cookie
from ._paths import CHROMIUM_BROWSERS, SUPPORTED_BROWSERS, ChromiumLayout, chromium_layout, firefox_roots
from ._safari import parse_safari
from ._store import snapshot

Picks = Callable[[str, str], bool]
Profile = str | PathLike[str] | None

PLATFORMS = ("darwin", "linux")
WINDOWS_EPOCH_OFFSET = 11644473600  # seconds from 1601-01-01, Chromium's epoch, to 1970-01-01
HOST_KEY_HASH_META_VERSION = 24
SAFARI_STORES = (
    "~/Library/Cookies/Cookies.binarycookies",
    "~/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies",
)


def check_platform(browser: str) -> None:
    if sys.platform not in PLATFORMS:
        raise Unsupported(f"jarlift reads browsers on macOS and Linux, not {sys.platform}")
    if browser not in SUPPORTED_BROWSERS:
        raise Unsupported(f"unknown browser {browser!r}; jarlift reads {', '.join(sorted(SUPPORTED_BROWSERS))}")
    if browser == "safari" and sys.platform != "darwin":
        raise Unsupported("Safari is read on macOS only")


def _exists(path: Path) -> bool:
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except PermissionError:
        raise PermissionDenied(f"the operating system refused to look at {path}") from None
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise UnsafePath(f"{path} leads through a symlink loop") from None
        raise
    return True


def _is_dir(path: Path) -> bool:
    return _exists(path) and os.path.isdir(path)


def _is_path(profile: str | PathLike[str]) -> bool:
    return isinstance(profile, PathLike) or os.sep in profile


def _name(profile: str) -> str:
    if profile in ("", ".", ".."):
        raise ValueError(f"profile name {profile!r} is not a profile; pass a name or a path")
    return profile


def _find_refusing_symlinks(profile_dir: Path, relative: str) -> Path | None:
    candidate = profile_dir.resolve() / relative
    if not _exists(candidate):
        return None
    if os.path.realpath(candidate) != str(candidate):
        raise UnsafePath(f"{candidate} leads out of the profile directory through a symlink")
    return candidate


def chromium_store(browser: str, profile: Profile) -> tuple[Path, ChromiumLayout]:
    layout = chromium_layout(browser)
    root = Path(layout.browser_dir)
    if profile is None:
        directory = root / "Default" if layout.supports_profiles else root
    elif _is_path(profile):
        directory = Path(profile).expanduser()
    elif not layout.supports_profiles:
        raise ValueError(f"{browser} has no profiles; pass profile=None or a path")
    else:
        directory = root / _name(str(profile))
    if not _is_dir(directory):
        raise NoStore(f"no {browser} profile at {directory}")
    for relative in ("Network/Cookies", "Cookies"):
        db = _find_refusing_symlinks(directory, relative)
        if db is not None:
            return db, layout
    raise NoStore(f"no cookie database in the {browser} profile at {directory}")


def _firefox_profiles(profile: Profile) -> Iterable[Path]:
    roots = [Path(root) for root in firefox_roots()]
    if profile is not None and _is_path(profile):
        yield Path(profile).expanduser()
    elif profile is not None:
        name = _name(str(profile))
        for root in roots:
            yield root / name
            yield root / "Profiles" / name
    else:
        for root in roots:
            yield root
            for parent in (root, root / "Profiles"):
                if _is_dir(parent):
                    try:
                        yield from sorted(p for p in parent.iterdir() if p.is_dir())
                    except PermissionError:
                        raise PermissionDenied(f"the operating system refused to list {parent}") from None


def firefox_store(profile: Profile) -> Path:
    found: dict[Path, Path] = {}
    for directory in _firefox_profiles(profile):
        if _is_dir(directory):
            db = _find_refusing_symlinks(directory, "cookies.sqlite")
            if db is not None:
                found.setdefault(db, directory)
    if not found:
        raise NoStore("no Firefox profile with a cookies.sqlite" + (f" named {profile}" if profile else ""))
    if len(found) > 1:
        listed = ", ".join(sorted(str(d) for d in found.values()))
        raise AmbiguousProfile(f"Firefox has more than one profile ({listed}); pass profile=")
    return next(iter(found))


def safari_store(profile: Profile) -> Path:
    if profile is not None:
        if not _is_path(profile):
            raise ValueError("Safari has no named profiles; pass the path of Cookies.binarycookies")
        return Path(profile).expanduser()
    for candidate in SAFARI_STORES:
        path = Path(candidate).expanduser()
        try:
            if _exists(path):
                return path
        except PermissionDenied:
            raise FullDiskAccessDenied(f"macOS refused to look at {path}; grant Full Disk Access") from None
    raise NoStore("no Safari cookie store in ~/Library")


@dataclass(frozen=True)
class _CaseInsensitiveHosts:
    domain: str

    def where(self, column: str) -> str:
        return f"({column} COLLATE NOCASE IN (?, ?) OR {column} LIKE ? ESCAPE '\\')"

    @property
    def params(self) -> tuple[str, str, str]:
        escaped = self.domain.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return (self.domain, "." + self.domain, "%." + escaped)

    @staticmethod
    def host(raw: bytes) -> str:
        return raw.decode("utf-8", "replace").removeprefix(".").lower()


def _cookie(name: str, value: str, host_key: str, path: str, secure: bool, expires: int | None) -> Cookie:
    try:
        return Cookie(
            name=name,
            value=value,
            domain=host_key.removeprefix(".").lower(),
            host_only=not host_key.startswith("."),
            path=path,
            secure=secure,
            expires=expires,
        )
    except ValueError as error:
        raise StoreUnreadable(str(error)) from None


def _refuse(failed: list[str], browser: str, domain: str) -> None:
    if failed:
        listed = ", ".join(repr(n) for n in failed)
        raise Undecryptable(
            f"{len(failed)} {browser} cookie(s) for {domain} could not be decrypted or decoded: {listed}",
            names=tuple(failed),
        )


def _columns(connection: sqlite3.Connection, table: str) -> set[str]:
    rows = connection.execute(f"PRAGMA table_info({table})").fetchall()
    return {row[1].decode() for row in rows}


def _text(raw: bytes) -> str | None:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _texts(*raws: bytes) -> list[str] | None:
    texts = []
    for raw in raws:
        text = _text(raw)
        if text is None:
            return None
        texts.append(text)
    return texts


def _sql_type(cell: object) -> str:
    return {bytes: "text", int: "an integer", float: "a float"}.get(type(cell), "NULL")


def _text_cell(cell: object, column: str, db: Path) -> bytes:
    if not isinstance(cell, bytes):
        raise StoreUnreadable(f"{db} has a cookie row whose {column} is {_sql_type(cell)}, not text")
    return cell


def _integer(cell: object, column: str, db: Path, *, null: bool) -> int | None:
    if isinstance(cell, int) or (null and cell is None):
        return cell
    raise StoreUnreadable(f"{db} has a cookie row whose {column} is {_sql_type(cell)}, not an integer")


def _meta_version(cell: object, db: Path) -> int:
    if isinstance(cell, int):
        return cell
    if isinstance(cell, bytes) and cell.strip().isdigit():
        return int(cell)
    raise StoreUnreadable(f"{db} has a meta version that is {_sql_type(cell)}, not an integer")


def decrypt(encrypted: bytes, host_key: bytes, meta_version: int, keys: ChromiumKeys) -> str | None:
    version, body = encrypted[:3], encrypted[3:]
    if keys.stores_plaintext(version):
        try:
            return encrypted.decode()
        except UnicodeDecodeError:
            return None
    candidates = keys.candidates(version)
    if not body or len(body) % 16:
        return None
    for key in candidates:
        plain = aes_cbc_decrypt(body, key)
        pad = plain[-1]
        if not 1 <= pad <= 16 or plain[-pad:] != bytes([pad]) * pad:
            continue
        plain = plain[:-pad]
        if meta_version >= HOST_KEY_HASH_META_VERSION:
            if plain[:32] != hashlib.sha256(host_key).digest():
                continue
            plain = plain[32:]
        try:
            return plain.decode()
        except UnicodeDecodeError:
            continue
    return None


def read_chromium(browser: str, db: Path, layout: ChromiumLayout, domain: str, picks: Picks) -> list[Cookie]:
    with snapshot(db) as connection:
        meta = connection.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()
        columns = _columns(connection, "cookies")
        required = {"host_key", "name", "value", "encrypted_value", "path", "expires_utc"}
        if meta is None or not required <= columns:
            raise StoreUnreadable(f"{db} is not a Chromium cookie database")
        secure = "is_secure" if "is_secure" in columns else "secure"
        order = "creation_utc" if "creation_utc" in columns else "rowid"
        unpartitioned = "AND top_frame_site_key = ''" if "top_frame_site_key" in columns else ""
        hosts = _CaseInsensitiveHosts(domain)
        rows = connection.execute(
            f"SELECT host_key, name, value, encrypted_value, path, expires_utc, {secure} FROM cookies"
            f" WHERE {hosts.where('host_key')} {unpartitioned}"
            f" ORDER BY {order}",
            hosts.params,
        ).fetchall()
    meta_version = _meta_version(meta[0], db)
    keys: ChromiumKeys | None = None
    found, failed = [], []
    for row in rows:
        host_key, raw_name = _text_cell(row[0], "host_key", db), _text_cell(row[1], "name", db)
        name = raw_name.decode("utf-8", "replace")
        if not picks(hosts.host(host_key), name):
            continue
        value, encrypted, raw_path = (
            _text_cell(row[2], "value", db),
            _text_cell(row[3], "encrypted_value", db),
            _text_cell(row[4], "path", db),
        )
        expires_utc = _integer(row[5], "expires_utc", db, null=True)
        is_secure = _integer(row[6], secure, db, null=False)
        text: str | None
        if value:
            text = _text(value)
        elif encrypted:
            keys = keys or ChromiumKeys(layout.keyring_name)
            text = decrypt(encrypted, host_key, meta_version, keys)
        else:
            text = ""
        fields = _texts(raw_name, host_key, raw_path)
        if text is None or fields is None:
            failed.append(name)
            continue
        expires = expires_utc // 1_000_000 - WINDOWS_EPOCH_OFFSET if expires_utc else None
        found.append(_cookie(fields[0], text, fields[1], fields[2], bool(is_secure), expires))
    _refuse(failed, browser, domain)
    return found


def read_firefox(db: Path, domain: str, picks: Picks) -> list[Cookie]:
    with snapshot(db) as connection:
        schema = connection.execute("PRAGMA user_version").fetchone()[0]
        columns = _columns(connection, "moz_cookies")
        if not {"host", "name", "value", "path", "expiry", "isSecure", "originAttributes"} <= columns:
            raise StoreUnreadable(f"{db} is not a Firefox cookie database")
        order = "creationTime" if "creationTime" in columns else "id"
        hosts = _CaseInsensitiveHosts(domain)
        rows = connection.execute(
            "SELECT host, name, value, path, expiry, isSecure FROM moz_cookies"
            f" WHERE originAttributes = '' AND {hosts.where('host')}"
            f" ORDER BY {order}",
            hosts.params,
        ).fetchall()
    found, failed = [], []
    for row in rows:
        host, raw_name = _text_cell(row[0], "host", db), _text_cell(row[1], "name", db)
        name = raw_name.decode("utf-8", "replace")
        if not picks(hosts.host(host), name):
            continue
        value, raw_path = _text_cell(row[2], "value", db), _text_cell(row[3], "path", db)
        expiry = _integer(row[4], "expiry", db, null=True)
        is_secure = _integer(row[5], "isSecure", db, null=False)
        fields = _texts(raw_name, value, host, raw_path)
        if fields is None:
            failed.append(name)
            continue
        expires = None if expiry is None else (expiry // 1000 if schema >= 16 else expiry)
        found.append(_cookie(fields[0], fields[1], fields[2], fields[3], bool(is_secure), expires))
    _refuse(failed, "firefox", domain)
    return found


def read_safari(path: Path, domain: str, picks: Picks) -> list[Cookie]:
    try:
        fd, _ = open_owned(path)
    except PermissionDenied:
        raise FullDiskAccessDenied(f"macOS refused to open {path}; grant Full Disk Access") from None
    found, failed = [], []
    for record in parse_safari(read_all(fd)):
        name = record.name.decode("utf-8", "replace")
        if not picks(record.domain.removeprefix("."), name):
            continue
        fields = _texts(record.name, record.value, record.path)
        if fields is None:
            failed.append(name)
            continue
        found.append(_cookie(fields[0], fields[1], record.domain, fields[2], record.secure, record.expires))
    _refuse(failed, "safari", domain)
    return found


def read_store(browser: str, profile: Profile, domain: str, picks: Picks) -> tuple[list[Cookie], Path]:
    try:
        return _read_store(browser, profile, domain, picks)
    except PermissionError as error:
        raise PermissionDenied(f"the operating system refused access to {error.filename}") from None


def _read_store(browser: str, profile: Profile, domain: str, picks: Picks) -> tuple[list[Cookie], Path]:
    if browser in CHROMIUM_BROWSERS:
        db, layout = chromium_store(browser, profile)
        return read_chromium(browser, db, layout, domain, picks), db
    if browser == "firefox":
        db = firefox_store(profile)
        return read_firefox(db, domain, picks), db
    path = safari_store(profile)
    return read_safari(path, domain, picks), path
