from __future__ import annotations

import signal
import sys
from collections.abc import Callable, Generator, Iterator
from pathlib import Path

import pytest
from hypothesis import HealthCheck, settings

import jarlift._keyring

settings.register_profile("default", suppress_health_check=[HealthCheck.function_scoped_fixture], deadline=None)
settings.load_profile("default")


def _unreachable(keyring_name: str) -> Iterator[bytes]:
    # Not an AssertionError: jarlift turns any Exception from a keyring into KeyringDenied, and a test
    # that expects KeyringDenied would pass. pytest.fail raises a BaseException.
    pytest.fail("a test reached the OS keyring; use the keyring fixture")
    yield


@pytest.fixture(autouse=True)
def sandbox(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(jarlift._keyring, "passwords", _unreachable)
    return home


@pytest.fixture
def keyring(monkeypatch: pytest.MonkeyPatch) -> Callable[[bytes | BaseException | None], None]:
    def answer_with(answer: bytes | BaseException | None) -> None:
        def passwords(keyring_name: str) -> Iterator[bytes]:
            if isinstance(answer, BaseException):
                raise answer
            if answer is not None:
                yield answer

        monkeypatch.setattr(jarlift._keyring, "passwords", passwords)

    return answer_with


@pytest.fixture
def no_hang() -> Generator[None]:
    def hung(signum: int, frame: object) -> None:
        raise TimeoutError("the test blocked for 5 seconds")

    previous = signal.signal(signal.SIGALRM, hung)
    signal.alarm(5)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
