from __future__ import annotations

import importlib
import os
import shutil
import sqlite3
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

import pytest
import yt_dlp.cookies
from hypothesis import given
from hypothesis import strategies as st
from stores import MAC_PASSWORD, V11_PASSWORD, ChromiumStore, Row, Scheme, store_order
from strategies import DOMAIN, INSIDE, LEAK_MARKER, PATHS, expiries, marked_values, mixed_case_hosts, names

import jarlift
from jarlift import (
    KeyringDenied,
    NoStore,
    PermissionDenied,
    StoreBusy,
    StoreUnreadable,
    Undecryptable,
    UnsafePath,
    read,
)

OUTSIDE = ["example.org", "notexample.com", "com.example"]
GOOD = [Scheme.IN_VALUE_COLUMN, Scheme.V10, Scheme.V11]
BAD = [Scheme.V10_UNDER_WRONG_KEY, Scheme.UNKNOWN_PREFIX, Scheme.V10_PARTIAL_BLOCK]


def rows(schemes: list[Scheme], hosts: list[str]) -> st.SearchStrategy[Row]:
    return st.builds(
        Row,
        host_key=st.sampled_from(hosts).flatmap(lambda h: st.sampled_from([h, "." + h])),
        name=names,
        value=marked_values,
        path=st.sampled_from(PATHS),
        expires=expiries,
        secure=st.booleans(),
        scheme=st.sampled_from(schemes),
    )


def _key(row: Row) -> tuple[str, str, str]:
    return (row.host_key, row.name, row.path)


def _expected(row: Row) -> tuple[object, ...]:
    return (
        row.name,
        row.value,
        row.host_key.removeprefix("."),
        not row.host_key.startswith("."),
        row.path,
        row.secure,
        row.expires,
    )


def _got(jar: jarlift.Jar) -> list[tuple[object, ...]]:
    return [(c.name, c.value, c.domain, c.host_only, c.path, c.secure, c.expires) for c in jar.cookies()]


def _in_domain(row: Row) -> bool:
    host = row.host_key.removeprefix(".")
    return host == DOMAIN or host.endswith("." + DOMAIN)


@given(
    before=st.lists(rows(GOOD, INSIDE + OUTSIDE), max_size=8, unique_by=_key),
    after=st.lists(rows(GOOD, INSIDE + OUTSIDE), max_size=8, unique_by=_key),
    meta_version=st.sampled_from([23, 24]),
)
def test_reads_the_domain_from_the_database_and_its_wal(
    keyring: Callable[[object], None], before: list[Row], after: list[Row], meta_version: int
) -> None:
    keyring(V11_PASSWORD)
    with tempfile.TemporaryDirectory() as scratch:
        store = ChromiumStore(Path(scratch) / "Default", meta_version=meta_version).put_all(before)
        store.checkpoint()
        store.put_all(after)
        expected = [_expected(r) for r in store_order([*before, *after]) if _in_domain(r)]
        try:
            jar = read("chromium", domain=DOMAIN, profile=store.profile)
        finally:
            store.close()
    assert _got(jar) == expected
    assert all(LEAK_MARKER not in text for text in (repr(jar), *map(repr, jar.cookies())))


@given(host=mixed_case_hosts())
def test_a_host_is_selected_whatever_its_case(host: str) -> None:
    with tempfile.TemporaryDirectory() as scratch:
        store = ChromiumStore(Path(scratch) / "Default").put_all([Row(host, "sid", "1", scheme=Scheme.IN_VALUE_COLUMN)])
        try:
            jar = read("chromium", domain=DOMAIN, profile=store.profile)
        finally:
            store.close()
    assert [(c.name, c.domain, c.host_only) for c in jar.cookies()] == [
        ("sid", host.removeprefix(".").lower(), not host.startswith("."))
    ]


def test_a_cookie_refreshed_after_the_last_checkpoint_is_seen(tmp_path: Path) -> None:
    store = ChromiumStore(tmp_path / "Default").put_all([Row("." + DOMAIN, "sid", LEAK_MARKER + "old")])
    store.checkpoint()
    store.put(Row("." + DOMAIN, "sid", LEAK_MARKER + "fresh"))
    main_only = tmp_path / "main-only"
    shutil.copy(store.db, main_only)
    stale = sqlite3.connect(main_only).execute("SELECT count(*) FROM cookies WHERE value = ''").fetchone()
    assert stale == (1,)
    try:
        assert read("chromium", domain=DOMAIN, profile=store.profile)["sid"] == LEAK_MARKER + "fresh"
    finally:
        store.close()


@given(
    good=st.lists(rows([Scheme.IN_VALUE_COLUMN, Scheme.V10], INSIDE), max_size=5, unique_by=_key),
    bad=rows(BAD, INSIDE),
    meta_version=st.sampled_from([23, 24]),
)
def test_an_undecryptable_selected_cookie_refuses_the_jar(good: list[Row], bad: Row, meta_version: int) -> None:
    good = [r for r in good if _key(r) != _key(bad)]
    with tempfile.TemporaryDirectory() as scratch:
        store = ChromiumStore(Path(scratch) / "Default", meta_version=meta_version).put_all([*good, bad])
        try:
            with pytest.raises(Undecryptable) as raised:
                read("chromium", domain=DOMAIN, profile=store.profile)
        finally:
            store.close()
    assert raised.value.names == (bad.name,)
    assert bad.name in str(raised.value)
    assert LEAK_MARKER not in str(raised.value)


@given(
    good=st.lists(rows([Scheme.IN_VALUE_COLUMN, Scheme.V10], INSIDE), max_size=5, unique_by=_key),
    bad=rows([Scheme.V10_OTHER_HOSTS_HASH], INSIDE),
)
def test_a_value_hashed_for_another_host_refuses_the_jar(good: list[Row], bad: Row) -> None:
    good = [r for r in good if _key(r) != _key(bad)]
    with tempfile.TemporaryDirectory() as scratch:
        store = ChromiumStore(Path(scratch) / "Default", meta_version=24).put_all([*good, bad])
        try:
            with pytest.raises(Undecryptable) as raised:
                read("chromium", domain=DOMAIN, profile=store.profile)
        finally:
            store.close()
    assert raised.value.names == (bad.name,)


@given(
    good=st.lists(rows([Scheme.IN_VALUE_COLUMN, Scheme.V10], INSIDE), max_size=5, unique_by=_key),
    bad=rows(BAD, OUTSIDE),
)
def test_an_undecryptable_cookie_on_another_domain_is_ignored(good: list[Row], bad: Row) -> None:
    with tempfile.TemporaryDirectory() as scratch:
        store = ChromiumStore(Path(scratch) / "Default").put_all([*good, bad])
        try:
            jar = read("chromium", domain=DOMAIN, profile=store.profile)
        finally:
            store.close()
    assert sorted(_got(jar), key=repr) == sorted(map(_expected, good), key=repr)


@given(
    good=st.lists(rows([Scheme.IN_VALUE_COLUMN, Scheme.V10], INSIDE), min_size=1, max_size=5, unique_by=_key),
    bad=rows(BAD, INSIDE),
)
def test_an_undecryptable_cookie_not_asked_for_is_ignored(good: list[Row], bad: Row) -> None:
    bad = Row(bad.host_key, "unasked~", bad.value, bad.path, bad.expires, bad.secure, bad.scheme)
    with tempfile.TemporaryDirectory() as scratch:
        store = ChromiumStore(Path(scratch) / "Default").put_all([*good, bad])
        try:
            jar = read("chromium", domain=DOMAIN, names={r.name for r in good}, profile=store.profile)
        finally:
            store.close()
    assert sorted(_got(jar), key=repr) == sorted(map(_expected, good), key=repr)


def test_v11_without_a_keyring_key_is_keyring_denied(tmp_path: Path, keyring: Callable[[object], None]) -> None:
    keyring(None)
    store = ChromiumStore(tmp_path / "Default").put_all([Row(DOMAIN, "sid", LEAK_MARKER + "x", scheme=Scheme.V11)])
    try:
        with pytest.raises(KeyringDenied):
            read("chromium", domain=DOMAIN, profile=store.profile)
        keyring(RuntimeError(LEAK_MARKER + "from the keyring"))
        with pytest.raises(KeyringDenied) as raised:
            read("chromium", domain=DOMAIN, profile=store.profile)
    finally:
        store.close()
    assert "RuntimeError" in str(raised.value)
    assert LEAK_MARKER not in str(raised.value)
    assert raised.value.__cause__ is None and raised.value.__suppress_context__


def test_v10_cookies_never_ask_the_keyring(tmp_path: Path) -> None:
    store = ChromiumStore(tmp_path / "Default").put_all(
        [
            Row(DOMAIN, "a", "1"),
            Row(DOMAIN, "b", "2", scheme=Scheme.IN_VALUE_COLUMN),
            Row("other.org", "c", "3", scheme=Scheme.V11),
        ]
    )
    try:
        assert dict(read("chromium", domain=DOMAIN, profile=store.profile)) == {"a": "1", "b": "2"}
    finally:
        store.close()


@pytest.fixture
def keychain(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    asked: list[str] = []

    def password(keyring_name: str, logger: object) -> bytes:
        asked.append(keyring_name)
        return MAC_PASSWORD

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(yt_dlp.cookies, "_get_mac_keyring_password", password)
    return asked


@pytest.mark.parametrize("meta_version", [23, 24])
def test_macos_asks_the_keychain_once_for_v10_cookies(tmp_path: Path, keychain: list[str], meta_version: int) -> None:
    store = ChromiumStore(tmp_path / "Default", meta_version=meta_version).put_all(
        [
            Row(DOMAIN, "a", "1", scheme=Scheme.MAC_V10),
            Row(DOMAIN, "b", "2", scheme=Scheme.MAC_V10),
            Row(DOMAIN, "c", "3", scheme=Scheme.MAC_UNPREFIXED_PLAINTEXT),
        ]
    )
    try:
        assert dict(read("chromium", domain=DOMAIN, profile=store.profile)) == {"a": "1", "b": "2", "c": "3"}
    finally:
        store.close()
    assert keychain == ["Chromium"]


def test_macos_never_asks_the_keychain_without_a_v10_cookie(tmp_path: Path, keychain: list[str]) -> None:
    store = ChromiumStore(tmp_path / "Default").put_all(
        [
            Row(DOMAIN, "a", "1", scheme=Scheme.MAC_UNPREFIXED_PLAINTEXT),
            Row(DOMAIN, "b", "2", scheme=Scheme.IN_VALUE_COLUMN),
            Row("other.org", "c", "3", scheme=Scheme.MAC_V10),
        ]
    )
    try:
        assert dict(read("chromium", domain=DOMAIN, profile=store.profile)) == {"a": "1", "b": "2"}
    finally:
        store.close()
    assert keychain == []


def test_macos_without_a_keychain_password_is_keyring_denied(
    tmp_path: Path, keychain: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(yt_dlp.cookies, "_get_mac_keyring_password", lambda keyring_name, logger: None)
    store = ChromiumStore(tmp_path / "Default").put_all([Row(DOMAIN, "sid", "1", scheme=Scheme.MAC_V10)])
    try:
        with pytest.raises(KeyringDenied):
            read("chromium", domain=DOMAIN, profile=store.profile)
    finally:
        store.close()


def test_macos_unprefixed_value_that_is_not_utf8_is_undecryptable(tmp_path: Path, keychain: list[str]) -> None:
    store = ChromiumStore(tmp_path / "Default")
    store.conn.execute(
        "INSERT INTO cookies (creation_utc, host_key, name, value, encrypted_value, path, expires_utc, is_secure)"
        " VALUES (1, ?, 'sid', '', ?, '/', 0, 0)",
        (DOMAIN, b"\xff" + LEAK_MARKER.encode()),
    )
    try:
        with pytest.raises(Undecryptable) as raised:
            read("chromium", domain=DOMAIN, profile=store.profile)
    finally:
        store.close()
    assert raised.value.names == ("sid",)
    assert LEAK_MARKER not in str(raised.value)
    assert keychain == []


def test_a_control_character_in_a_value_is_refused_without_the_value(tmp_path: Path) -> None:
    store = ChromiumStore(tmp_path / "Default").put_all(
        [Row(DOMAIN, "sid", LEAK_MARKER + "a\nb", scheme=Scheme.IN_VALUE_COLUMN)]
    )
    try:
        with pytest.raises(StoreUnreadable) as raised:
            read("chromium", domain=DOMAIN, profile=store.profile)
    finally:
        store.close()
    assert "sid" in str(raised.value)
    assert LEAK_MARKER not in str(raised.value)


def test_partitioned_cookies_are_left_out(tmp_path: Path) -> None:
    store = ChromiumStore(tmp_path / "Default")
    store.put(Row(DOMAIN, "sid", "first-party"))
    store.put(Row(DOMAIN, "sid", "partitioned"), top_frame_site_key="https://other.org")
    try:
        assert dict(read("chromium", domain=DOMAIN, profile=store.profile)) == {"sid": "first-party"}
    finally:
        store.close()


def _browser_dir(home: Path, browser: str = "chromium") -> Path:
    return home / ".config" / browser


def test_no_profile_means_the_default_profile(sandbox: Path) -> None:
    default = ChromiumStore(_browser_dir(sandbox) / "Default").put_all([Row(DOMAIN, "who", "default")])
    other = ChromiumStore(_browser_dir(sandbox) / "Profile 1").put_all([Row(DOMAIN, "who", "other")])
    try:
        assert read("chromium", domain=DOMAIN)["who"] == "default"
        assert read("chromium", domain=DOMAIN, profile="Profile 1")["who"] == "other"
        assert read("chromium", domain=DOMAIN, profile=other.profile)["who"] == "other"
    finally:
        default.close()
        other.close()


def test_the_cookie_database_may_sit_in_the_profile_directory(sandbox: Path) -> None:
    store = ChromiumStore(_browser_dir(sandbox, "google-chrome") / "Default", network=False)
    store.put(Row(DOMAIN, "sid", "1"))
    try:
        jar = read("chrome", domain=DOMAIN)
    finally:
        store.close()
    assert dict(jar) == {"sid": "1"}
    assert jar.store == store.db.resolve()
    assert jar.browser == "chrome"


def test_opera_has_no_profiles(sandbox: Path) -> None:
    store = ChromiumStore(_browser_dir(sandbox, "opera"), network=False).put_all([Row(DOMAIN, "sid", "1")])
    try:
        assert dict(read("opera", domain=DOMAIN)) == {"sid": "1"}
        with pytest.raises(ValueError):
            read("opera", domain=DOMAIN, profile="Default")
    finally:
        store.close()


def test_a_missing_profile_or_database_is_no_store(sandbox: Path, tmp_path: Path) -> None:
    with pytest.raises(NoStore):
        read("chromium", domain=DOMAIN)
    (_browser_dir(sandbox) / "Default").mkdir(parents=True)
    with pytest.raises(NoStore):
        read("chromium", domain=DOMAIN)
    with pytest.raises(NoStore):
        read("chromium", domain=DOMAIN, profile=tmp_path / "absent")


@pytest.mark.parametrize("name", ["..", ".", ""])
def test_a_profile_name_cannot_leave_the_browser_directory(name: str) -> None:
    with pytest.raises(ValueError):
        read("chromium", domain=DOMAIN, profile=name)


def test_a_symlinked_database_is_refused(tmp_path: Path) -> None:
    store = ChromiumStore(tmp_path / "elsewhere").put_all([Row(DOMAIN, "sid", "1")])
    profile = tmp_path / "Default" / "Network"
    profile.mkdir(parents=True)
    (profile / "Cookies").symlink_to(store.db)
    try:
        with pytest.raises(UnsafePath):
            read("chromium", domain=DOMAIN, profile=tmp_path / "Default")
    finally:
        store.close()


def test_a_profile_reached_through_a_symlinked_ancestor_is_read(tmp_path: Path) -> None:
    store = ChromiumStore(tmp_path / "real" / "Default").put_all([Row(DOMAIN, "sid", "1")])
    (tmp_path / "link").symlink_to(tmp_path / "real")
    try:
        jar = read("chromium", domain=DOMAIN, profile=tmp_path / "link" / "Default")
    finally:
        store.close()
    assert dict(jar) == {"sid": "1"}
    assert jar.store == store.db.resolve()


def test_a_symlinked_directory_inside_the_profile_is_refused(tmp_path: Path) -> None:
    store = ChromiumStore(tmp_path / "elsewhere").put_all([Row(DOMAIN, "sid", "1")])
    (tmp_path / "Default").mkdir()
    (tmp_path / "Default" / "Network").symlink_to(tmp_path / "elsewhere" / "Network")
    try:
        with pytest.raises(UnsafePath):
            read("chromium", domain=DOMAIN, profile=tmp_path / "Default")
    finally:
        store.close()


@pytest.mark.parametrize("which", ["Cookies", "Cookies-wal"])
def test_a_fifo_in_place_of_the_store_is_refused_without_blocking(tmp_path: Path, no_hang: None, which: str) -> None:
    network = tmp_path / "Default" / "Network"
    network.mkdir(parents=True)
    if which == "Cookies-wal":
        ChromiumStore(tmp_path / "Default").put_all([Row(DOMAIN, "sid", "1")]).close()
        (network / "Cookies-wal").unlink(missing_ok=True)
    os.mkfifo(network / which, 0o600)
    with pytest.raises(UnsafePath):
        read("chromium", domain=DOMAIN, profile=tmp_path / "Default")


def test_a_symlink_loop_inside_the_profile_is_refused(tmp_path: Path) -> None:
    profile = tmp_path / "Default"
    profile.mkdir()
    (profile / "Network").symlink_to(profile / "Network")
    with pytest.raises(UnsafePath):
        read("chromium", domain=DOMAIN, profile=profile)


def test_a_store_owned_by_another_user_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = ChromiumStore(tmp_path / "Default").put_all([Row(DOMAIN, "sid", "1")])
    uid = os.getuid()
    monkeypatch.setattr(os, "getuid", lambda: uid + 1)
    try:
        with pytest.raises(UnsafePath):
            read("chromium", domain=DOMAIN, profile=store.profile)
    finally:
        store.close()


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any file")
def test_an_unreadable_store_is_permission_denied(tmp_path: Path) -> None:
    store = ChromiumStore(tmp_path / "Default").put_all([Row(DOMAIN, "sid", "1")])
    store.db.chmod(0)
    try:
        with pytest.raises(PermissionDenied):
            read("chromium", domain=DOMAIN, profile=store.profile)
    finally:
        store.db.chmod(0o600)
        store.close()


def test_a_file_that_is_not_a_cookie_database_is_unreadable(tmp_path: Path) -> None:
    (tmp_path / "Default" / "Network").mkdir(parents=True)
    (tmp_path / "Default" / "Network" / "Cookies").write_bytes(b"not sqlite " * 100)
    with pytest.raises(StoreUnreadable):
        read("chromium", domain=DOMAIN, profile=tmp_path / "Default")
    (tmp_path / "Default" / "Network" / "Cookies").unlink()
    sqlite3.connect(tmp_path / "Default" / "Network" / "Cookies").execute("CREATE TABLE cookies(x)").connection.close()
    with pytest.raises(StoreUnreadable):
        read("chromium", domain=DOMAIN, profile=tmp_path / "Default")


@pytest.mark.parametrize("busy", [0, 1, 2, 3])
def test_a_store_that_changes_during_a_copy_is_copied_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, busy: int
) -> None:
    _store = importlib.import_module("jarlift._store")
    store = ChromiumStore(tmp_path / "Default").put_all([Row(DOMAIN, "sid", "0")])
    copy = _store.copy_file
    attempts = 0

    def copy_while_the_browser_writes(source: Path, target: Path) -> None:
        nonlocal attempts
        copy(source, target)
        if source == store.db:
            attempts += 1
            if attempts <= busy:
                store.put(Row(DOMAIN, "sid", str(attempts)))

    monkeypatch.setattr(_store, "copy_file", copy_while_the_browser_writes)
    try:
        if busy < 3:
            assert read("chromium", domain=DOMAIN, profile=store.profile)["sid"] == str(busy)
            assert attempts == busy + 1
        else:
            with pytest.raises(StoreBusy):
                read("chromium", domain=DOMAIN, profile=store.profile)
            assert attempts == 3
    finally:
        store.close()


@given(limit=st.integers(min_value=1, max_value=8192))
def test_a_short_write_still_copies_the_whole_store(monkeypatch: pytest.MonkeyPatch, limit: int) -> None:
    write = os.write
    with tempfile.TemporaryDirectory() as scratch:
        store = ChromiumStore(Path(scratch) / "Default").put_all([Row(DOMAIN, f"n{i}", "x" * 300) for i in range(20)])
        store.checkpoint()
        store.put(Row(DOMAIN, "fresh", "in-the-wal"))
        try:
            with monkeypatch.context() as patch:
                patch.setattr(os, "write", lambda fd, data: write(fd, bytes(data)[:limit]))
                jar = read("chromium", domain=DOMAIN, profile=store.profile)
        finally:
            store.close()
    assert len(jar) == 21 and jar["fresh"] == "in-the-wal"


def test_the_snapshot_is_removed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    scratch = tmp_path / "tmp"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    store = ChromiumStore(tmp_path / "Default").put_all(
        [Row(DOMAIN, "sid", "1"), Row(DOMAIN, "bad", "x", scheme=Scheme.UNKNOWN_PREFIX)]
    )
    try:
        with pytest.raises(Undecryptable):
            read("chromium", domain=DOMAIN, profile=store.profile)
        read("chromium", domain=DOMAIN, names=["sid"], profile=store.profile)
    finally:
        store.close()
    assert list(scratch.iterdir()) == []
