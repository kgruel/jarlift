"""A damaged store raises a JarliftError, never another exception (docs/api.md: a failed read raises
a JarliftError; ValueError and TypeError are for bad arguments).

Each row is on the domain, so SQL selects it, and each cell holds whatever SQLite can store:
NULL, an integer, a float, text, invalid UTF-8 stored as text, or a blob.
"""

from __future__ import annotations

import sqlite3
import tempfile
from collections.abc import Callable
from pathlib import Path

from hypothesis import example, given
from hypothesis import strategies as st
from stores import FIREFOX_SCHEMA, V11_PASSWORD
from strategies import DOMAIN, INSIDE

from jarlift import JarliftError, read

# A cell that SQLite stores as it is, and a flag: store bytes as TEXT (True) or as a BLOB (False).
cells = st.one_of(
    st.none(),
    st.integers(min_value=-(2**63), max_value=2**63 - 1),
    st.floats(allow_nan=False),
    st.text(max_size=8),
    st.binary(max_size=40),
)
as_text = st.booleans()
hosts = st.one_of(
    st.sampled_from(INSIDE).flatmap(lambda h: st.sampled_from([h, "." + h])),
    st.binary(max_size=4).map(lambda prefix: prefix + b"." + DOMAIN.encode()),
)

LOOSE_CHROMIUM = """
CREATE TABLE meta(key, value);
CREATE TABLE cookies(creation_utc, host_key, top_frame_site_key DEFAULT '', name, value, encrypted_value,
    path, expires_utc, is_secure);
"""


GOOD_FIREFOX: dict[str, tuple[object, bool]] = {
    "host": (b".example.com", True),
    "name": (b"sid", True),
    "value": (b"v", True),
    "path": (b"/", True),
    "expiry": (2_000_000_000_000, False),
    "isSecure": (1, False),
}
GOOD_CHROMIUM: dict[str, tuple[object, bool]] = {
    **{k: v for k, v in GOOD_FIREFOX.items() if k not in ("host", "expiry", "isSecure")},
    "host_key": (b".example.com", True),
    "encrypted_value": (b"", False),
    "expires_utc": (0, False),
    "is_secure": (1, False),
}


def _cell(value: object, text: bool) -> str:
    return "CAST(? AS TEXT)" if text and isinstance(value, bytes) else "?"


def _insert(connection: sqlite3.Connection, table: str, row: dict[str, tuple[object, bool]]) -> None:
    columns = ", ".join(row)
    places = ", ".join(_cell(value, text) for value, text in row.values())
    connection.execute(
        f"INSERT OR REPLACE INTO {table} ({columns}) VALUES ({places})", [value for value, _ in row.values()]
    )


def _row(names: list[str]) -> st.SearchStrategy[dict[str, tuple[object, bool]]]:
    return st.fixed_dictionaries(
        {name: st.tuples(hosts if name in ("host", "host_key") else cells, as_text) for name in names}
    )


def _read_or_refuse(browser: str, profile: Path) -> None:
    try:
        read(browser, domain=DOMAIN, profile=profile)  # ty: ignore[invalid-argument-type]
    except JarliftError:
        pass


@given(
    rows=st.lists(
        _row(["host_key", "name", "value", "encrypted_value", "path", "expires_utc", "is_secure"]), max_size=3
    ),
    meta=st.one_of(st.sampled_from(["23", "24"]), cells),
)
# A subdomain whose host_key is not UTF-8 (UnicodeDecodeError before), and a meta version that is
# not a number (ValueError before).
@example(rows=[{**GOOD_CHROMIUM, "host_key": (b"sub\xff.example.com", True)}], meta="24")
@example(rows=[GOOD_CHROMIUM], meta="bad")
def test_a_damaged_chromium_store_raises_a_jarlift_error(
    keyring: Callable[[object], None], rows: list[dict[str, tuple[object, bool]]], meta: object
) -> None:
    keyring(V11_PASSWORD)
    with tempfile.TemporaryDirectory() as scratch:
        profile = Path(scratch) / "Default"
        profile.mkdir()
        connection = sqlite3.connect(profile / "Cookies")
        connection.execute("PRAGMA synchronous=OFF")
        connection.executescript(LOOSE_CHROMIUM)
        connection.execute("INSERT INTO meta VALUES ('version', ?)", (meta,))
        for index, row in enumerate(rows):
            _insert(connection, "cookies", {"creation_utc": (index, False), **row})
        connection.commit()
        connection.close()
        _read_or_refuse("chromium", profile)


@given(
    rows=st.lists(_row(["host", "name", "value", "path", "expiry", "isSecure"]), max_size=3),
    schema=st.sampled_from([15, 16, 17]),
)
# NULL in a nullable column (AttributeError before).
@example(rows=[{**GOOD_FIREFOX, "value": (None, False)}], schema=17)
@example(rows=[{**GOOD_FIREFOX, "host": (b"sub\xff.example.com", True)}], schema=17)
def test_a_damaged_firefox_store_raises_a_jarlift_error(
    rows: list[dict[str, tuple[object, bool]]], schema: int
) -> None:
    with tempfile.TemporaryDirectory() as scratch:
        profile = Path(scratch) / "abcd.default"
        profile.mkdir()
        connection = sqlite3.connect(profile / "cookies.sqlite")
        connection.execute("PRAGMA synchronous=OFF")
        connection.executescript(FIREFOX_SCHEMA)
        connection.execute(f"PRAGMA user_version={schema}")
        for row in rows:
            _insert(connection, "moz_cookies", row)
        connection.commit()
        connection.close()
        _read_or_refuse("firefox", profile)
