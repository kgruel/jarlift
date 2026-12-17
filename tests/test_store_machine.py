from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from hypothesis import settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, precondition, rule
from stores import ChromiumStore, FirefoxStore, Row, Scheme
from strategies import DOMAIN, LEAK_MARKER, PATHS

from jarlift import Browser, read

HOSTS = ["example.com", ".example.com", "www.example.com", ".api.example.com", ".example.org", "notexample.com"]
NAMES = ["sid", "token", "csrf"]


class _StoreMachine(RuleBasedStateMachine):
    browser: Browser
    scheme: Scheme = Scheme.IN_VALUE_COLUMN

    def __init__(self) -> None:
        super().__init__()
        self.scratch = Path(tempfile.mkdtemp())
        self.store = self.open(self.scratch / "profile")
        self.model: dict[tuple[str, str, str], str] = {}
        self.counter = 0

    def open(self, profile: Path) -> ChromiumStore | FirefoxStore:
        raise NotImplementedError

    @rule(host=st.sampled_from(HOSTS), name=st.sampled_from(NAMES), path=st.sampled_from(PATHS[:3]))
    def set_cookie(self, host: str, name: str, path: str) -> None:
        self.counter += 1
        value = f"{LEAK_MARKER}{self.counter}"
        self.store.put(Row(host, name, value, path=path, scheme=self.scheme))
        self.model[(host, name, path)] = value

    @precondition(lambda self: self.model)
    @rule(data=st.data())
    def delete_cookie(self, data: st.DataObject) -> None:
        key = data.draw(st.sampled_from(sorted(self.model)))
        self.store.delete(*key)
        del self.model[key]

    @rule()
    def checkpoint(self) -> None:
        self.store.checkpoint()

    @invariant()
    def read_sees_every_write(self) -> None:
        jar = read(self.browser, domain=DOMAIN, profile=self.store.profile)
        got = {(("" if c.host_only else ".") + c.domain, c.name, c.path): c.value for c in jar.cookies()}
        wanted = {
            key: value
            for key, value in self.model.items()
            if key[0].removeprefix(".") == DOMAIN or key[0].endswith("." + DOMAIN)
        }
        assert got == wanted

    def teardown(self) -> None:
        self.store.close()
        shutil.rmtree(self.scratch)


class ChromiumMachine(_StoreMachine):
    browser: Browser = "chromium"
    scheme: Scheme = Scheme.V10

    def open(self, profile: Path) -> ChromiumStore:
        return ChromiumStore(profile)


class FirefoxMachine(_StoreMachine):
    browser: Browser = "firefox"

    def open(self, profile: Path) -> FirefoxStore:
        return FirefoxStore(profile)


TestChromium = ChromiumMachine.TestCase
TestChromium.settings = settings(max_examples=30, stateful_step_count=20, deadline=None)
TestFirefox = FirefoxMachine.TestCase
TestFirefox.settings = settings(max_examples=30, stateful_step_count=20, deadline=None)
