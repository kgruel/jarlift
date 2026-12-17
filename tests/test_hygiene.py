from __future__ import annotations

import os
import tempfile
import traceback
from collections.abc import Callable
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from stores import V11_PASSWORD, ChromiumStore, FirefoxStore, Row, Scheme
from strategies import DOMAIN, LEAK_MARKER, PATHS, marked_values, names

from jarlift import JarliftError, read

HOSTS = ["example.com", ".example.com", "www.example.com", ".example.org"]
SCHEMES = [
    Scheme.IN_VALUE_COLUMN,
    Scheme.V10,
    Scheme.V11,
    Scheme.V10_UNDER_WRONG_KEY,
    Scheme.UNKNOWN_PREFIX,
    Scheme.V10_PARTIAL_BLOCK,
]

rows = st.builds(
    Row,
    host_key=st.sampled_from(HOSTS),
    name=names,
    value=st.one_of(marked_values, marked_values.map(lambda v: v + "\n")),
    path=st.sampled_from(PATHS),
    scheme=st.sampled_from(SCHEMES),
)


def _shown(error: BaseException) -> str:
    return "".join(traceback.format_exception(error)) + repr(error.args)


@given(
    store_rows=st.lists(rows, max_size=8, unique_by=lambda r: (r.host_key, r.name, r.path)),
    wanted=st.one_of(st.none(), st.sets(names, min_size=1, max_size=3)),
    answer=st.sampled_from([V11_PASSWORD, None, RuntimeError(LEAK_MARKER + "keyring")]),
)
def test_no_value_leaves_through_a_repr_or_an_error(
    keyring: Callable[[object], None],
    store_rows: list[Row],
    wanted: set[str] | None,
    answer: object,
) -> None:
    keyring(answer)
    with tempfile.TemporaryDirectory() as scratch:
        store = ChromiumStore(Path(scratch) / "Default").put_all(store_rows)
        try:
            jar = read("chromium", domain=DOMAIN, names=wanted, profile=store.profile)
        except JarliftError as error:
            assert LEAK_MARKER not in _shown(error)
            return
        finally:
            store.close()
    shown = [repr(jar), str(jar), *map(repr, jar.cookies()), *map(str, jar.cookies())]
    for name in jar:
        try:
            jar[name]
        except JarliftError as error:
            shown.append(_shown(error))
    assert not any(LEAK_MARKER in text for text in shown)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any directory")
def test_an_unreadable_firefox_root_is_permission_denied(sandbox: Path) -> None:
    store = FirefoxStore(sandbox / ".mozilla" / "firefox" / "abcd.default").put_all([Row(DOMAIN, "sid", "1")])
    root = sandbox / ".mozilla" / "firefox"
    root.chmod(0)
    try:
        with pytest.raises(JarliftError) as raised:
            read("firefox", domain=DOMAIN)
        assert raised.value.kind == "permission-denied"
    finally:
        root.chmod(0o700)
        store.close()
