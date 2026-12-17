from __future__ import annotations

import tempfile
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from stores import SESSION_EXPIRY, FirefoxStore, Row, Scheme, store_order
from strategies import DOMAIN, INSIDE, PATHS, expiries, marked_values, mixed_case_hosts, names

from jarlift import AmbiguousProfile, NoStore, read

OUTSIDE = ["example.org", "notexample.com"]


def rows(hosts: list[str]) -> st.SearchStrategy[Row]:
    return st.builds(
        Row,
        host_key=st.sampled_from(hosts).flatmap(lambda h: st.sampled_from([h, "." + h])),
        name=names,
        value=marked_values,
        path=st.sampled_from(PATHS),
        expires=expiries,
        secure=st.booleans(),
        scheme=st.just(Scheme.IN_VALUE_COLUMN),
    )


def _key(row: Row) -> tuple[str, str, str]:
    return (row.host_key, row.name, row.path)


def _expected(row: Row) -> tuple[object, ...]:
    host = row.host_key.removeprefix(".")
    expires = SESSION_EXPIRY if row.expires is None else row.expires
    return (row.name, row.value, host, not row.host_key.startswith("."), row.path, row.secure, expires)


def _in_domain(row: Row) -> bool:
    host = row.host_key.removeprefix(".")
    return host == DOMAIN or host.endswith("." + DOMAIN)


@given(
    before=st.lists(rows(INSIDE + OUTSIDE), max_size=8, unique_by=_key),
    after=st.lists(rows(INSIDE + OUTSIDE), max_size=8, unique_by=_key),
    schema_version=st.sampled_from([15, 16, 17]),
)
def test_reads_the_domain_from_the_database_and_its_wal(
    before: list[Row], after: list[Row], schema_version: int
) -> None:
    with tempfile.TemporaryDirectory() as scratch:
        store = FirefoxStore(Path(scratch) / "abcd.default", schema_version=schema_version).put_all(before)
        store.checkpoint()
        store.put_all(after)
        try:
            jar = read("firefox", domain=DOMAIN, profile=store.profile)
        finally:
            store.close()
    got = [(c.name, c.value, c.domain, c.host_only, c.path, c.secure, c.expires) for c in jar.cookies()]
    assert got == [_expected(r) for r in store_order([*before, *after]) if _in_domain(r)]


@given(host=mixed_case_hosts())
def test_a_host_is_selected_whatever_its_case(host: str) -> None:
    with tempfile.TemporaryDirectory() as scratch:
        store = FirefoxStore(Path(scratch) / "abcd.default").put_all(
            [Row(host, "sid", "1", scheme=Scheme.IN_VALUE_COLUMN)]
        )
        try:
            jar = read("firefox", domain=DOMAIN, profile=store.profile)
        finally:
            store.close()
    assert [(c.name, c.domain, c.host_only) for c in jar.cookies()] == [
        ("sid", host.removeprefix(".").lower(), not host.startswith("."))
    ]


def test_an_underscore_in_the_domain_is_not_a_like_wildcard(tmp_path: Path) -> None:
    store = FirefoxStore(tmp_path / "abcd.default").put_all(
        [Row("my_site.com", "sid", "1", scheme=Scheme.IN_VALUE_COLUMN)]
    )
    store.conn.execute(
        "INSERT INTO moz_cookies (originAttributes, name, value, host, path, expiry, isSecure)"
        " VALUES ('', NULL, 'x', 'sub.myXsite.com', '/', 0, 0)"
    )
    try:
        assert dict(read("firefox", domain="my_site.com", profile=store.profile)) == {"sid": "1"}
    finally:
        store.close()


def test_a_cookie_refreshed_after_the_last_checkpoint_is_seen(tmp_path: Path) -> None:
    store = FirefoxStore(tmp_path / "abcd.default").put_all(
        [Row("." + DOMAIN, "sid", "old", scheme=Scheme.IN_VALUE_COLUMN)]
    )
    store.checkpoint()
    store.put(Row("." + DOMAIN, "sid", "fresh", scheme=Scheme.IN_VALUE_COLUMN))
    try:
        assert read("firefox", domain=DOMAIN, profile=store.profile)["sid"] == "fresh"
    finally:
        store.close()


def test_containers_and_partitioned_cookies_are_left_out(tmp_path: Path) -> None:
    store = FirefoxStore(tmp_path / "abcd.default")
    store.put(Row(DOMAIN, "sid", "default", scheme=Scheme.IN_VALUE_COLUMN))
    store.put(Row(DOMAIN, "sid", "work", scheme=Scheme.IN_VALUE_COLUMN), origin_attributes="^userContextId=2")
    store.put(
        Row(DOMAIN, "sid", "third", scheme=Scheme.IN_VALUE_COLUMN),
        origin_attributes="^partitionKey=%28https%2Cother.org%29",
    )
    try:
        assert dict(read("firefox", domain=DOMAIN, profile=store.profile)) == {"sid": "default"}
    finally:
        store.close()


def _root(home: Path) -> Path:
    return home / ".mozilla" / "firefox"


def test_one_profile_is_found_without_naming_it(sandbox: Path) -> None:
    store = FirefoxStore(_root(sandbox) / "abcd.default-release").put_all(
        [Row(DOMAIN, "sid", "1", scheme=Scheme.IN_VALUE_COLUMN)]
    )
    try:
        assert dict(read("firefox", domain=DOMAIN)) == {"sid": "1"}
        assert dict(read("firefox", domain=DOMAIN, profile="abcd.default-release")) == {"sid": "1"}
    finally:
        store.close()


def test_two_profiles_need_a_name(sandbox: Path) -> None:
    first = FirefoxStore(_root(sandbox) / "abcd.default").put_all(
        [Row(DOMAIN, "who", "a", scheme=Scheme.IN_VALUE_COLUMN)]
    )
    second = FirefoxStore(sandbox / ".config" / "mozilla" / "firefox" / "efgh.work")
    second.put(Row(DOMAIN, "who", "b", scheme=Scheme.IN_VALUE_COLUMN))
    try:
        with pytest.raises(AmbiguousProfile) as raised:
            read("firefox", domain=DOMAIN)
        assert "abcd.default" in str(raised.value) and "efgh.work" in str(raised.value)
        assert read("firefox", domain=DOMAIN, profile="efgh.work")["who"] == "b"
    finally:
        first.close()
        second.close()


def test_no_profile_is_no_store(sandbox: Path) -> None:
    with pytest.raises(NoStore):
        read("firefox", domain=DOMAIN)
    with pytest.raises(NoStore):
        read("firefox", domain=DOMAIN, profile="absent")
