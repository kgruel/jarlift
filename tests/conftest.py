"""Every test runs in a sandbox: a temporary HOME and XDG_CONFIG_HOME, sys.platform reading
"linux", and an OS keyring that fails the test if it is reached. No test reads a real profile,
the real Keychain or the real Secret Service."""

from __future__ import annotations

import signal
import sys
from collections.abc import Callable, Generator
from pathlib import Path

import pytest
import yt_dlp.cookies
from hypothesis import HealthCheck, settings

settings.register_profile("default", suppress_health_check=[HealthCheck.function_scoped_fixture], deadline=None)
settings.load_profile("default")


def _unreachable(*args: object, **kwargs: object) -> bytes:
    raise AssertionError("a test reached the OS keyring; use the keyring fixture")


@pytest.fixture(autouse=True)
def sandbox(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(yt_dlp.cookies, "_get_linux_keyring_password", _unreachable)
    monkeypatch.setattr(yt_dlp.cookies, "_get_mac_keyring_password", _unreachable)
    return home


@pytest.fixture
def keyring(monkeypatch: pytest.MonkeyPatch) -> Callable[[object], None]:
    """Make the Linux keyring answer with `answer`: a password, None, or an exception to raise."""

    def answer_with(answer: object) -> None:
        def password(*args: object, **kwargs: object) -> bytes | None:
            if isinstance(answer, BaseException):
                raise answer
            return answer  # ty: ignore[invalid-explicit-return]

        monkeypatch.setattr(yt_dlp.cookies, "_get_linux_keyring_password", password)

    return answer_with


@pytest.fixture
def no_hang() -> Generator[None]:
    """Fail the test, instead of hanging the run, when it blocks for 5 seconds."""

    def hung(signum: int, frame: object) -> None:
        raise TimeoutError("the test blocked for 5 seconds")

    previous = signal.signal(signal.SIGALRM, hung)
    signal.alarm(5)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
