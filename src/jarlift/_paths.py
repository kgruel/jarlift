"""Where each browser keeps its cookie store, and the name its keyring entry carries."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class ChromiumLayout:
    browser_dir: str
    keyring_name: str
    supports_profiles: bool


# browser: (under ~/Library/Application Support, macOS keyring name, under $XDG_CONFIG_HOME, Linux keyring name)
_CHROMIUM = {
    "brave": ("BraveSoftware/Brave-Browser", "Brave", "BraveSoftware/Brave-Browser", "Brave"),
    "chrome": ("Google/Chrome", "Chrome", "google-chrome", "Chrome"),
    "chromium": ("Chromium", "Chromium", "chromium", "Chromium"),
    "edge": ("Microsoft Edge", "Microsoft Edge", "microsoft-edge", "Chromium"),
    "opera": ("com.operasoftware.Opera", "Opera", "opera", "Chromium"),
    "vivaldi": ("Vivaldi", "Vivaldi", "vivaldi", "Chrome"),
    "whale": ("Naver/Whale", "Whale", "naver-whale", "Whale"),
}
_WITHOUT_PROFILES = {"opera"}

CHROMIUM_BROWSERS = frozenset(_CHROMIUM)
SUPPORTED_BROWSERS = CHROMIUM_BROWSERS | {"firefox", "safari"}


def _config_home() -> str:
    return os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")


def chromium_layout(browser: str) -> ChromiumLayout:
    mac_dir, mac_name, linux_dir, linux_name = _CHROMIUM[browser]
    if sys.platform == "darwin":
        root, relative, keyring_name = os.path.expanduser("~/Library/Application Support"), mac_dir, mac_name
    else:
        root, relative, keyring_name = _config_home(), linux_dir, linux_name
    return ChromiumLayout(os.path.join(root, relative), keyring_name, browser not in _WITHOUT_PROFILES)


def firefox_roots() -> list[str]:
    if sys.platform == "darwin":
        return [os.path.expanduser("~/Library/Application Support/Firefox/Profiles")]
    return [
        os.path.join(_config_home(), "mozilla/firefox"),  # Firefox 147 and later
        *map(
            os.path.expanduser,
            (
                "~/.mozilla/firefox",
                "~/.var/app/org.mozilla.firefox/config/mozilla/firefox",
                "~/.var/app/org.mozilla.firefox/.mozilla/firefox",
                "~/snap/firefox/common/.mozilla/firefox",
            ),
        ),
    ]
