"""Firefox stores: plaintext moz_cookies in WAL mode, built by tests/stores.py."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from stores import FirefoxStore, Row
from strategies import DOMAIN, INSIDE, PATHS, expiries, mixed_case_hosts, names, secrets

from jarlift import AmbiguousProfile, NoStore, read

OUTSIDE = ["example.org", "notexample.com"]
SESSION = 2**31  # tests/stores.py writes a session cookie with this expiry


def rows(hosts: list[str]) -> st.SearchStrategy[Row]:
    return st.builds(
        Row,
        host_key=st.sampled_from(hosts).flatmap(lambda h: st.sampled_from([h, "." + h])),
        name=names,
        value=secrets,
        path=st.sampled_from(PATHS),
        expires=expiries,
        secure=st.booleans(),
        scheme=st.just("plain"),
    )


def _key(row: Row) -> tuple[str, str, str]:
    return (row.host_key, row.name, row.path)


def _expected(row: Row) -> tuple[object, ...]:
    host = row.host_key.removeprefix(".")
    expires = SESSION if row.expires is None else row.expires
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
        final = {_key(r): r for r in [*before, *after]}
        try:
            jar = read("firefox", domain=DOMAIN, profile=store.profile)
        finally:
            store.close()
    got = [(c.name, c.value, c.domain, c.host_only, c.path, c.secure, c.expires) for c in jar.cookies()]
    assert sorted(got, key=repr) == sorted((_expected(r) for r in final.values() if _in_domain(r)), key=repr)


@pytest.mark.xfail(strict=True, reason="SQL matches the host case-sensitively, Python does not")
@given(host=mixed_case_hosts())
def test_a_host_is_selected_whatever_its_case(host: str) -> None:
    """The Python check lower-cases the host, so the SQL that selects rows must not miss one
    that differs only in case."""
    with tempfile.TemporaryDirectory() as scratch:
        store = FirefoxStore(Path(scratch) / "abcd.default").put_all([Row(host, "sid", "1", scheme="plain")])
        try:
            jar = read("firefox", domain=DOMAIN, profile=store.profile)
        finally:
            store.close()
    assert [(c.name, c.domain, c.host_only) for c in jar.cookies()] == [
        ("sid", host.removeprefix(".").lower(), not host.startswith("."))
    ]


def test_a_cookie_refreshed_after_the_last_checkpoint_is_seen(tmp_path: Path) -> None:
    store = FirefoxStore(tmp_path / "abcd.default").put_all([Row("." + DOMAIN, "sid", "old", scheme="plain")])
    store.checkpoint()
    store.put(Row("." + DOMAIN, "sid", "fresh", scheme="plain"))
    try:
        assert read("firefox", domain=DOMAIN, profile=store.profile)["sid"] == "fresh"
    finally:
        store.close()


def test_containers_and_partitioned_cookies_are_left_out(tmp_path: Path) -> None:
    store = FirefoxStore(tmp_path / "abcd.default")
    store.put(Row(DOMAIN, "sid", "default", scheme="plain"))
    store.put(Row(DOMAIN, "sid", "work", scheme="plain"), origin_attributes="^userContextId=2")
    store.put(Row(DOMAIN, "sid", "third", scheme="plain"), origin_attributes="^partitionKey=%28https%2Cother.org%29")
    try:
        assert dict(read("firefox", domain=DOMAIN, profile=store.profile)) == {"sid": "default"}
    finally:
        store.close()


def _root(home: Path) -> Path:
    return home / ".mozilla" / "firefox"


def test_one_profile_is_found_without_naming_it(sandbox: Path) -> None:
    store = FirefoxStore(_root(sandbox) / "abcd.default-release").put_all([Row(DOMAIN, "sid", "1", scheme="plain")])
    try:
        assert dict(read("firefox", domain=DOMAIN)) == {"sid": "1"}
        assert dict(read("firefox", domain=DOMAIN, profile="abcd.default-release")) == {"sid": "1"}
    finally:
        store.close()


def test_two_profiles_need_a_name(sandbox: Path) -> None:
    first = FirefoxStore(_root(sandbox) / "abcd.default").put_all([Row(DOMAIN, "who", "a", scheme="plain")])
    second = FirefoxStore(sandbox / ".config" / "mozilla" / "firefox" / "efgh.work")
    second.put(Row(DOMAIN, "who", "b", scheme="plain"))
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
