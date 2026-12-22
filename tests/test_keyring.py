"""The Linux keyrings, faked below `_keyring.passwords`: a Secret Service and a `kwallet-query`."""

from __future__ import annotations

import stat
from collections.abc import Callable, Iterable
from pathlib import Path

import pytest
import secretstorage
from stores import V11_PASSWORD, ChromiumStore, Row, Scheme

from jarlift import KeyringDenied, Undecryptable, _keyring, read

GENUINE = _keyring.passwords
DOMAIN = "example.com"
STALE = b"the password of another desktop's keyring"


class Entry:
    def __init__(self, password: bytes) -> None:
        self._password = password

    def get_label(self) -> str:
        return "Chromium Safe Storage"

    def get_secret(self) -> bytes:
        return self._password


class SecretService:
    """`secretstorage`'s connection and default collection in one."""

    def __init__(self, passwords: Iterable[bytes]) -> None:
        self._entries = [Entry(password) for password in passwords]

    def close(self) -> None: ...

    def get_all_items(self) -> list[Entry]:
        return self._entries


@pytest.fixture
def desktop(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Callable[..., Path]:
    """Sets what each keyring holds. Returns the file that lists the kwallet-query runs."""

    def holding(
        *,
        secret_service: Iterable[bytes] | Exception = (),
        kwallet: bytes | None = None,
        wallet_name: bytes = b"   kdewallet\n",
    ) -> Path:
        def connect() -> SecretService:
            if isinstance(secret_service, Exception):
                raise secret_service
            return SecretService(secret_service)

        monkeypatch.setattr(_keyring, "passwords", GENUINE)
        monkeypatch.setattr(secretstorage, "dbus_init", connect)
        monkeypatch.setattr(secretstorage, "get_default_collection", lambda connection: connection)
        path, asked = tmp_path / "bin", tmp_path / "asked"
        path.mkdir()
        answer = "failed to read, no such entry" if kwallet is None else kwallet.decode()
        octal = "".join(f"\\{byte:03o}" for byte in wallet_name)
        for name, body in (
            ("dbus-send", f"printf '{octal}'"),
            ("kwallet-query", f'echo "$@" >> "{asked}"\necho "{answer}"'),
        ):
            script = path / name
            script.write_text(f"#!/bin/sh\n{body}\n")
            script.chmod(stat.S_IRWXU)
        monkeypatch.setenv("PATH", str(path))
        return asked

    return holding


@pytest.fixture
def read_sid(tmp_path: Path) -> Callable[[Scheme], str]:
    def read_one(scheme: Scheme) -> str:
        rows = [Row(DOMAIN, "sid", "right", scheme=scheme), Row(DOMAIN, "other", "x", scheme=scheme)]
        store = ChromiumStore(tmp_path / "Default").put_all(rows)
        try:
            return read("chromium", domain=DOMAIN, profile=store.profile)["sid"]
        finally:
            store.close()

    return read_one


@pytest.mark.parametrize("name", [None, "GNOME", "KDE"])
def test_no_password_is_keyring_denied_on_every_desktop(
    desktop: Callable[..., Path],
    read_sid: Callable[[Scheme], str],
    monkeypatch: pytest.MonkeyPatch,
    name: str | None,
) -> None:
    if name is None:
        monkeypatch.delenv("XDG_CURRENT_DESKTOP", raising=False)
    else:
        monkeypatch.setenv("XDG_CURRENT_DESKTOP", name)
    desktop()
    with pytest.raises(KeyringDenied, match="Chromium Safe Storage"):
        read_sid(Scheme.V11)


def test_kwallet_is_not_asked_when_the_secret_services_password_is_right(
    desktop: Callable[..., Path], read_sid: Callable[[Scheme], str]
) -> None:
    asked = desktop(secret_service=[V11_PASSWORD], kwallet=STALE)
    assert read_sid(Scheme.V11) == "right"
    assert not asked.exists()


@pytest.mark.parametrize("secret_service", [[], [STALE], RuntimeError("no Secret Service on this bus")])
def test_kwallet_is_asked_once_when_the_secret_service_does_not_help(
    desktop: Callable[..., Path], read_sid: Callable[[Scheme], str], secret_service: list[bytes] | Exception
) -> None:
    asked = desktop(secret_service=secret_service, kwallet=V11_PASSWORD)
    assert read_sid(Scheme.V11) == "right"
    assert len(asked.read_text().splitlines()) == 1


@pytest.mark.xfail(strict=True, reason="only the first Secret Service entry is tried")
def test_each_secret_service_entry_with_the_browsers_label_is_tried(
    desktop: Callable[..., Path], read_sid: Callable[[Scheme], str]
) -> None:
    """Edge, Opera and Chromium all use the label "Chromium Safe Storage" on Linux."""
    asked = desktop(secret_service=[STALE, V11_PASSWORD])
    assert read_sid(Scheme.V11) == "right"
    assert not asked.exists()


@pytest.mark.xfail(strict=True, reason="the wallet's name is used as dbus-send printed it")
@pytest.mark.parametrize(
    ("printed", "asked_for"), [(b"", b"kdewallet"), (b" \n", b"kdewallet"), (b"  caf\xe9\n", b"caf\xe9")]
)
def test_kwallet_is_asked_whatever_dbus_send_prints_for_the_wallets_name(
    desktop: Callable[..., Path], read_sid: Callable[[Scheme], str], printed: bytes, asked_for: bytes
) -> None:
    asked = desktop(kwallet=V11_PASSWORD, wallet_name=printed)
    assert read_sid(Scheme.V11) == "right"
    assert asked.read_bytes().split()[-1] == asked_for


def test_a_value_under_the_empty_password_needs_no_keyring_password(
    desktop: Callable[..., Path], read_sid: Callable[[Scheme], str]
) -> None:
    desktop()
    assert read_sid(Scheme.V11_UNDER_EMPTY_PASSWORD) == "right"


def test_only_wrong_passwords_is_undecryptable(desktop: Callable[..., Path], read_sid: Callable[[Scheme], str]) -> None:
    desktop(secret_service=[STALE], kwallet=STALE)
    with pytest.raises(Undecryptable):
        read_sid(Scheme.V11)


def test_the_sandbox_fails_a_test_that_reaches_the_keyring(read_sid: Callable[[Scheme], str]) -> None:
    with pytest.raises(pytest.fail.Exception, match="reached the OS keyring"):
        read_sid(Scheme.V11)
