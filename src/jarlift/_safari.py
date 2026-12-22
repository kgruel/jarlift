"""Safari's Cookies.binarycookies: a big-endian page table, then little-endian pages of records.

Format: https://github.com/libyal/dtformats/blob/main/documentation/Safari%20Cookies.asciidoc
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from ._errors import StoreUnreadable

_MAC_EPOCH = datetime(2001, 1, 1, tzinfo=UTC)
_RECORD = struct.Struct("<I4xI4xIIII8xdd")  # size, flags, domain, name, path, value, expiry, creation
_SECURE = 1


@dataclass(frozen=True)
class SafariRecord:
    domain: str
    name: str
    value: str = field(repr=False)
    path: str
    secure: bool
    expires: int


@dataclass(frozen=True)
class SafariParse:
    records: list[SafariRecord]
    skipped_records: int


def _slice(data: bytes, start: int, size: int) -> bytes:
    if start + size > len(data):
        raise ValueError("a length runs past the end")
    return data[start : start + size]


def _unix_seconds(mac_time: float) -> int:
    """Raises OverflowError or ValueError for a date outside the years 1 to 9999. Only a damaged store
    has one, and read as a number it would make an expired cookie valid."""
    return int((_MAC_EPOCH + timedelta(seconds=mac_time)).timestamp())


def _record(record: bytes) -> SafariRecord | None:
    """None when a field is not UTF-8."""
    _size, flags, *starts, expiry, creation = _RECORD.unpack_from(record)
    expires, _ = _unix_seconds(expiry), _unix_seconds(creation)
    raws, cursor = [], _RECORD.size
    for start in starts:
        if start < cursor:
            raise ValueError("a field starts inside the one before it")
        end = record.index(0, start)
        raws.append(record[start:end])
        cursor = end + 1
    try:
        domain, name, path, value = (raw.decode() for raw in raws)
    except UnicodeDecodeError:
        return None
    return SafariRecord(domain.lower(), name, value, path, bool(flags & _SECURE), expires)


def _records(page: bytes) -> list[bytes]:
    if page[:4] != b"\0\0\1\0":
        raise ValueError("no page signature")
    (count,) = struct.unpack_from("<I", page, 4)
    records, cursor = [], 8 + 4 * count
    for start in struct.unpack_from(f"<{count}I", page, 8):
        if start < cursor:
            raise ValueError("a record starts inside the one before it")
        (size,) = struct.unpack_from("<I", page, start)
        records.append(_slice(page, start, size))
        cursor = start + size
    return records


def parse_safari(data: bytes) -> SafariParse:
    """The records in file order. A later one with the same domain, path and name replaces an earlier
    one in place."""
    found: dict[tuple[str, str, str], SafariRecord] = {}
    skipped = 0
    try:
        if data[:4] != b"cook":
            raise ValueError("no signature")
        (pages,) = struct.unpack_from(">I", data, 4)
        start = 8 + 4 * pages
        for size in struct.unpack_from(f">{pages}I", data, 8):
            for raw in _records(_slice(data, start, size)):
                record = _record(raw)
                if record is None:
                    skipped += 1
                else:
                    found[(record.domain, record.path, record.name)] = record
            start += size
    except (struct.error, ArithmeticError, ValueError):
        raise StoreUnreadable("Safari's cookie file does not parse") from None
    return SafariParse(list(found.values()), skipped)
