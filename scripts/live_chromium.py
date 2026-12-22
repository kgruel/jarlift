"""A real Chromium stores cookies with its key in a real gnome-keyring, and jarlift reads them back.

Usage: live_chromium.py [chromium|chrome|edge|brave]

It runs on a private D-Bus session with a temporary home, so it touches no keyring or browser profile
of yours. Set LIVE_KEYRING_LIBS to a library directory when gnome-keyring-daemon is unpacked, not
installed.
"""

from __future__ import annotations

import http.server
import os
import secrets
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import secretstorage

import jarlift
from jarlift._paths import chromium_layout

COMMANDS: dict[jarlift.Browser, tuple[str, ...]] = {
    "chromium": ("chromium", "chromium-browser"),
    "chrome": ("google-chrome", "google-chrome-stable"),
    "edge": ("microsoft-edge", "microsoft-edge-stable"),
    "brave": ("brave-browser", "brave-browser-stable"),
}
HOST = "jarlift.test"
WORK = "JARLIFT_LIVE_WORK"


def on_a_private_session(browser: jarlift.Browser) -> int:
    missing = [tool for tool in ("dbus-run-session", "gnome-keyring-daemon") if shutil.which(tool) is None]
    if not any(map(shutil.which, COMMANDS[browser])):
        missing.append(" or ".join(COMMANDS[browser]))
    if missing:
        print(f"not run: {', '.join(missing)} not on PATH")
        return 2
    with tempfile.TemporaryDirectory(prefix="jarlift-live-", ignore_cleanup_errors=True) as work:
        for name in ("home", "run"):
            Path(work, name).mkdir(mode=0o700)
        env = {"PATH": os.environ["PATH"], "LANG": "C.UTF-8", "HOME": f"{work}/home", "XDG_RUNTIME_DIR": f"{work}/run"}
        env |= {WORK: work} | {k: os.environ[k] for k in ("LIVE_KEYRING_LIBS", "PYTHONPATH") if k in os.environ}
        command = ["dbus-run-session", "--", sys.executable, __file__, browser]
        return subprocess.run(command, env=env, timeout=150, stderr=subprocess.DEVNULL).returncode


def start_keyring() -> subprocess.Popen[bytes]:
    libs = os.environ.get("LIVE_KEYRING_LIBS")
    daemon = subprocess.Popen(
        ["gnome-keyring-daemon", "--unlock", "--components=secrets", "--foreground"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        env=os.environ | ({"LD_LIBRARY_PATH": libs} if libs else {}),
    )
    assert daemon.stdin is not None
    daemon.stdin.write(b"live")
    daemon.stdin.close()
    return daemon


def collection() -> secretstorage.Collection:
    for _ in range(50):
        try:
            return secretstorage.get_default_collection(secretstorage.dbus_init())
        except secretstorage.exceptions.SecretStorageException:
            time.sleep(0.2)
    raise SystemExit("gnome-keyring gave no unlocked collection in 10 seconds")


def put_a_stale_entry_first(label: str) -> None:
    """gnome-keyring lists entries in an arbitrary order. Adds entries with the browser's label and a wrong password until one is listed before the browser's own."""
    keyring = collection()
    for n in range(50):
        first = next(item for item in keyring.get_all_items() if item.get_label() == label)
        if first.get_attributes().get("application", "").startswith("stale-"):
            return
        keyring.create_item(label, {"application": f"stale-{n}"}, b"a stale password")
    raise SystemExit("gnome-keyring listed the browser's entry first 50 times")


def store_of(profile: Path) -> Path | None:
    return next((path for path in (profile / "Network" / "Cookies", profile / "Cookies") if path.exists()), None)


def saved(profile: Path) -> int:
    store = store_of(profile)
    if store is None:
        return 0
    try:
        with sqlite3.connect(f"file:{store}?mode=ro", uri=True) as connection:
            return connection.execute("SELECT count(*) FROM cookies WHERE host_key LIKE ?", (f"%{HOST}",)).fetchone()[0]
    except sqlite3.Error:  # the browser is still creating it
        return 0


def visit(browser: jarlift.Browser, profiles: Path, cookies: dict[str, str]) -> None:
    """Opens the page and waits for the running browser to save its cookies, about 30 seconds. Asking it to
    quit is faster, but the launchers of Brave and of Debian's Chromium do not pass a signal on."""

    class SetsCookies(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Set-Cookie", f"host_only={cookies['host_only']}; Path=/; Max-Age=86400; HttpOnly")
            self.send_header("Set-Cookie", f"wide={cookies['wide']}; Path=/; Max-Age=86400; Domain={HOST}")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None: ...

    server = http.server.HTTPServer(("127.0.0.1", 0), SetsCookies)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    process = subprocess.Popen(
        [
            next(filter(None, map(shutil.which, COMMANDS[browser]))),
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--password-store=gnome-libsecret",
            f"--host-resolver-rules=MAP {HOST} 127.0.0.1",
            f"--user-data-dir={profiles}",
            f"http://{HOST}:{server.server_port}/",
        ],
        stdout=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        for _ in range(180):
            if saved(profiles / "Default") == len(cookies):
                return
            time.sleep(0.5)
        raise SystemExit(f"FAILED: {browser} saved no cookies in 90 seconds")
    finally:
        os.killpg(process.pid, signal.SIGKILL)
        server.shutdown()


def check(browser: jarlift.Browser, work: Path) -> int:
    cookies = {"host_only": secrets.token_hex(8), "wide": secrets.token_hex(8)}
    label, profile = f"{chromium_layout(browser).keyring_name} Safe Storage", work / "profiles" / "Default"
    daemon = start_keyring()
    try:
        collection()  # wait for the keyring, or Chromium falls back to its fixed key
        visit(browser, work / "profiles", cookies)
        store = store_of(profile)
        with sqlite3.connect(f"file:{store}?mode=ro", uri=True) as connection:
            prefixes = {row[0] for row in connection.execute("SELECT substr(encrypted_value, 1, 3) FROM cookies")}
            (meta,) = connection.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()
        about = f"{browser}, prefixes {sorted(prefixes)}, meta version {meta}"
        if prefixes != {b"v11"}:
            print(f"FAILED: the keyring was not used, or the format is new ({about})")
            return 1
        put_a_stale_entry_first(label)
        try:
            jar = jarlift.read(browser, domain=HOST, profile=profile)
        except jarlift.JarliftError as error:
            print(f"FAILED: {type(error).__name__}: {error} ({about})")
            return 1
        if dict(jar) != cookies:
            print(f"FAILED: read {sorted(jar)}, and a name or a value is wrong ({about})")
            return 1
        print(f"ok: {about}")
        return 0
    finally:
        daemon.terminate()
        daemon.wait(10)


if __name__ == "__main__":
    wanted = sys.argv[1] if len(sys.argv) > 1 else "chromium"
    chosen = next((browser for browser in COMMANDS if browser == wanted), None)
    if chosen is None:
        raise SystemExit(__doc__)
    work_dir = os.environ.get(WORK)
    raise SystemExit(check(chosen, Path(work_dir)) if work_dir else on_a_private_session(chosen))
