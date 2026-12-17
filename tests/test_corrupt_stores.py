from __future__ import annotations

import sqlite3
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from hypothesis import example, given
from hypothesis import strategies as st
from stores import FIREFOX_SCHEMA, V11_PASSWORD
from strategies import DOMAIN, INSIDE

from jarlift import Browser, JarliftError, read

cell_values = st.one_of(
    st.none(),
    st.integers(min_value=-(2**63), max_value=2**63 - 1),
    st.floats(allow_nan=False),
    st.text(max_size=8),
    st.binary(max_size=40),
)
hosts = st.one_of(
    st.sampled_from(INSIDE).flatmap(lambda h: st.sampled_from([h, "." + h])),
    st.binary(max_size=4).map(lambda prefix: prefix + b"." + DOMAIN.encode()),
)

LOOSE_CHROMIUM = """
CREATE TABLE meta(key, value);
CREATE TABLE cookies(creation_utc, host_key, top_frame_site_key DEFAULT '', name, value, encrypted_value,
    path, expires_utc, is_secure);
"""


@dataclass(frozen=True)
class Cell:
    value: object
    bytes_as_text: bool = False

    @property
    def placeholder(self) -> str:
        return "CAST(? AS TEXT)" if self.bytes_as_text and isinstance(self.value, bytes) else "?"


GOOD_FIREFOX: dict[str, Cell] = {
    "host": Cell(b".example.com", bytes_as_text=True),
    "name": Cell(b"sid", bytes_as_text=True),
    "value": Cell(b"v", bytes_as_text=True),
    "path": Cell(b"/", bytes_as_text=True),
    "expiry": Cell(2_000_000_000_000),
    "isSecure": Cell(1),
}
GOOD_CHROMIUM: dict[str, Cell] = {
    **{k: v for k, v in GOOD_FIREFOX.items() if k not in ("host", "expiry", "isSecure")},
    "host_key": Cell(b".example.com", bytes_as_text=True),
    "encrypted_value": Cell(b""),
    "expires_utc": Cell(0),
    "is_secure": Cell(1),
}


def _insert(connection: sqlite3.Connection, table: str, row: dict[str, Cell]) -> None:
    columns = ", ".join(row)
    places = ", ".join(c.placeholder for c in row.values())
    connection.execute(f"INSERT OR REPLACE INTO {table} ({columns}) VALUES ({places})", [c.value for c in row.values()])


def _row(names: list[str]) -> st.SearchStrategy[dict[str, Cell]]:
    return st.fixed_dictionaries(
        {name: st.builds(Cell, hosts if name in ("host", "host_key") else cell_values, st.booleans()) for name in names}
    )


def _read_or_refuse(browser: Browser, profile: Path) -> None:
    try:
        read(browser, domain=DOMAIN, profile=profile)
    except JarliftError:
        pass


@given(
    rows=st.lists(
        _row(["host_key", "name", "value", "encrypted_value", "path", "expires_utc", "is_secure"]), max_size=3
    ),
    meta=st.one_of(st.sampled_from(["23", "24"]), cell_values),
)
@example(rows=[{**GOOD_CHROMIUM, "host_key": Cell(b"sub\xff.example.com", bytes_as_text=True)}], meta="24")
@example(rows=[GOOD_CHROMIUM], meta="bad")
def test_a_damaged_chromium_store_raises_a_jarlift_error(
    keyring: Callable[[object], None], rows: list[dict[str, Cell]], meta: object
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
            _insert(connection, "cookies", {"creation_utc": Cell(index), **row})
        connection.commit()
        connection.close()
        _read_or_refuse("chromium", profile)


@given(
    rows=st.lists(_row(["host", "name", "value", "path", "expiry", "isSecure"]), max_size=3),
    schema=st.sampled_from([15, 16, 17]),
)
@example(rows=[{**GOOD_FIREFOX, "value": Cell(None)}], schema=17)
@example(rows=[{**GOOD_FIREFOX, "host": Cell(b"sub\xff.example.com", bytes_as_text=True)}], schema=17)
def test_a_damaged_firefox_store_raises_a_jarlift_error(rows: list[dict[str, Cell]], schema: int) -> None:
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
