"""The browser's "Safe Storage" password, from the OS. The only module that starts a process.

A keyring that holds no password gives nothing, never an empty password: Chromium did encrypt some
cookies under the empty one, so the two must stay apart.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import sys
from collections.abc import Iterator

_KWALLETS = (("org.kde.kwalletd6", "/modules/kwalletd6"), ("org.kde.kwalletd5", "/modules/kwalletd5"))


def _run(*command: str) -> bytes | None:
    done = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return done.stdout if done.returncode == 0 else None


def _keychain(keyring_name: str) -> Iterator[bytes]:
    found = _run(
        "/usr/bin/security", "find-generic-password", "-w", "-a", keyring_name, "-s", f"{keyring_name} Safe Storage"
    )
    if found is not None:
        yield found.removesuffix(b"\n")


def _secret_service(keyring_name: str) -> Iterator[bytes]:
    """Several entries can have one label, in an arbitrary order, so each is tried."""
    import secretstorage

    with contextlib.closing(secretstorage.dbus_init()) as connection:
        items = secretstorage.get_default_collection(connection).get_all_items()
        found = [item.get_secret() for item in items if item.get_label() == f"{keyring_name} Safe Storage"]
    yield from found


def _network_wallet() -> str:
    for service, path in _KWALLETS:
        with contextlib.suppress(OSError):
            name = _run(
                "dbus-send",
                "--session",
                "--print-reply=literal",
                f"--dest={service}",
                path,
                "org.kde.KWallet.networkWallet",
            )
            if name is not None and name.strip():
                return os.fsdecode(name.strip())
    return "kdewallet"


def _kwallet(keyring_name: str) -> Iterator[bytes]:
    if shutil.which("kwallet-query") is None:
        return
    found = _run(
        "kwallet-query",
        "--read-password",
        f"{keyring_name} Safe Storage",
        "--folder",
        f"{keyring_name} Keys",
        _network_wallet(),
    )
    if found is not None and not found.lower().startswith(b"failed to read"):  # it exits 0 for a missing entry
        yield found.removesuffix(b"\n")


def passwords(keyring_name: str) -> Iterator[bytes]:
    """Each password the OS keyrings hold, asking the next keyring only when the caller wants another.

    On Linux that is the Secret Service, then KWallet, whatever $XDG_CURRENT_DESKTOP says: a systemd
    timer or an ssh session does not have it, and a user who changed desktops has an old password in
    one keyring. Raises the first keyring's error when no keyring gave a password.
    """
    refusal: Exception | None = None
    found = False
    for ask in (_keychain,) if sys.platform == "darwin" else (_secret_service, _kwallet):
        try:
            for password in ask(keyring_name):
                found = True
                yield password
        except Exception as error:
            refusal = refusal or error
    if refusal is not None and not found:
        raise refusal
