# Changelog

All notable changes to jarlift are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); `[Unreleased]` is the release container,
one line per change. This project adheres to [Semantic Versioning](https://semver.org/); pre-1.0,
minor versions may carry breaking changes.

## [Unreleased]

## [0.1.0] - 2026-12-21

### Added

- `read(browser, *, domain, names=None, profile=None)` for Chromium browsers, Firefox and Safari on macOS and Linux.
- `Jar`, a read-only mapping with `cookies()` and `header(url)`, and `Cookie`. Neither shows a value in `repr`.
- `netscape_file(jar)`, a 0600 Netscape cookie file in a 0700 directory, removed on exit.
- `read_file(path, *, domain, names=None)` for an exported Netscape cookie file this user alone can read.
- Typed errors under `JarliftError`, each with a stable `kind`.
- A WAL-aware snapshot, so a cookie written since the browser's last checkpoint is read.
- Strict Chromium decryption: padding, domain hash and UTF-8 checks, and `Undecryptable` for any failed selected cookie.
- On Linux, both the Secret Service and KWallet are tried, with or without a desktop session, so a systemd timer can read v11 cookies.
- The only runtime dependencies are `cryptography` and, on Linux, `secretstorage`.
