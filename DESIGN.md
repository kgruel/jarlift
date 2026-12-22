# jarlift design

jarlift reads one domain's cookies from a local browser profile, in memory. It works on a fresh
snapshot of the browser's store, refuses to return a partial jar, and keeps values out of its text.
The public names are in [docs/api.md](docs/api.md).

## Guarantees

Each guarantee names the tests that hold it.

1. **One domain.** `read` needs a `domain` of two or more labels. A jar holds that domain and its
   subdomains, and nothing else. Rows outside the selection are never decrypted. (`test_jar.py`,
   `test_chromium.py`, `test_safari_and_platforms.py`)
2. **No partial jar.** When a selected Chromium value does not decrypt, or the value, name, host, or
   path of a selected row is not UTF-8, `read` raises `Undecryptable` with the cookie names. A
   selected row with NULL or a number where a cookie holds text, or text where it holds a number,
   raises `StoreUnreadable`. (`test_chromium.py`,
   `test_corrupt_stores.py`, `test_safari_and_platforms.py`)
3. **Fresh cookies.** A cookie written after the browser's last WAL checkpoint is read.
   (`test_chromium.py`, `test_firefox.py`, the machines in `test_store_machine.py`)
4. **Private files.** jarlift creates files only through `_files.py`: 0600 files with `O_CREAT`,
   `O_EXCL`, and `O_NOFOLLOW`, inside a 0700 `mkdtemp` directory, whatever the umask. Each directory
   is removed on exit, also after an exception. (`test_netscape.py`, `test_chromium.py`, and the
   writers ratchet in `test_ratchets.py`)
5. **No secret in text.** No `repr`, `str`, or exception text holds a cookie value. Exceptions from a
   keyring or a parser are raised `from None`, so a traceback does not show them. (`test_hygiene.py`,
   `test_jar.py`, `test_ratchets.py`)
6. **The store stays in the profile.** jarlift opens a store without following a symlink, refuses a
   symlink anywhere below the profile directory, a symlink loop, a file that is not a regular file
   (a FIFO is refused without blocking), and a file another user owns. (`test_chromium.py`, `test_netscape.py`)
7. **No network, no logging, and a process only for the keyring.** `src/` imports no network or
   logging module. Only `_keyring.py` starts a process: `/usr/bin/security` on macOS, `dbus-send` and
   `kwallet-query` on Linux. (`test_ratchets.py`, `test_ytdlp_oracle.py`)
8. **The keyring is asked only when needed.** A read that selects no encrypted cookie, or only v10
   cookies on Linux, never asks a keyring. On macOS only a selected v10 cookie asks the Keychain, once
   per read. On Linux each keyring is asked at most once per read, and KWallet only when no password
   from the Secret Service decrypted the value. (`test_chromium.py`, `test_keyring.py`)

## Files, keys, and logging

jarlift keeps cookies in memory. It has no cache and no save function. The only files it writes are
the store snapshot, removed before `read` returns, and the `netscape_file`, removed when its `with`
block exits.

On macOS, Chromium's key comes from the browser's "Safe Storage" Keychain item. macOS can show a
prompt for that item the first time jarlift reads it.

On Linux, the v11 key comes from the Secret Service or from KWallet 5 or 6. jarlift asks the Secret
Service, then KWallet, and does not choose by `XDG_CURRENT_DESKTOP`. A systemd timer or an ssh session
does not have that variable, and a user who changed desktops has an old password in one keyring. When
no password decrypts a v11 value, jarlift tries the empty one, because Chromium wrote some values under
it ([crbug.com/40055416](https://crbug.com/40055416)). Only then does it raise `KeyringDenied`, if no
keyring gave a password, or `Undecryptable`, if one did.

## How a read works

1. Refuse an unsupported platform or browser, and a missing or one-label domain.
2. Find the store. Chromium uses `Default` unless you name a profile. Firefox uses the only profile
   with a `cookies.sqlite` and raises `AmbiguousProfile` when there are several. jarlift does not
   take the most recently written store, as yt-dlp does, because that can switch accounts between runs.
3. Copy the database and its `-wal` file into a new 0700 directory. Compare each file's inode, size,
   and modification time before and after the copy. If either changed, copy again. After three
   copies that all changed, raise `StoreBusy`.
4. Open the copy. SQLite replays the WAL. Select the domain's rows in SQL, then check each host again
   in Python. Remove the copy.
5. Decrypt the selected Chromium values. Build the `Jar`.

## How a Chromium value is checked

AES-CBC does not report a wrong key: the result is an empty or garbled value. So jarlift checks three
things. The PKCS#7 padding must be valid. From meta version 24, the first 32 bytes must be the SHA-256
of the row's `host_key`, which is Chromium's own check. The text must be UTF-8. Before meta version 24
there is no domain hash, and a wrong key passes the two other checks with low but nonzero probability.

## Why the WAL is copied and the `-shm` is not

The main database file alone misses every cookie written since the last checkpoint, for Chromium and
for Firefox. jarlift copies `-wal` with it.

The `-shm` file is the WAL's shared-memory index. SQLite's Unix VFS truncates it and rebuilds it
from the WAL when the first connection opens a database, so a copied `-shm` is never read. A test
run during design opened a copy beside a random `-shm` and read the WAL rows correctly.

## Partitioned and container cookies

Chromium rows with a `top_frame_site_key`, and Firefox rows with any `originAttributes`, are left
out. Those are partitioned third-party cookies, container cookies, and first-party-isolated cookies.
A first-party request does not send them, and including them would give one name two values.

## Safari

`_safari.py` parses `Cookies.binarycookies`. The file is one flat list, so jarlift reads every record's
domain, and decodes the name, path, and value of the selected records only. A record whose domain is
not UTF-8 could be for any domain, so it raises `StoreUnreadable`. A date outside the years 1 to 9999
means a damaged store, and raises it too.

## yt-dlp as an oracle

The browser paths, the keyring names and commands, the key derivation, and the Safari format are
jarlift's own code, written from what yt-dlp knows. yt-dlp is a development dependency only, so an
application can use any release of it.

`test_ytdlp_oracle.py` checks jarlift against the release in `uv.lock`. Run
`uv lock --upgrade-package yt-dlp` and the suite: a failure there names what yt-dlp learned about a
browser. It does not show a browser change that yt-dlp has not caught up with.

The tests do not compare how yt-dlp reads Chromium's and Firefox's databases, where most of its fixes
are. So a weekly workflow runs `./dev upstream --issue`, which opens an issue with the diff when yt-dlp's
cookie module differs from the last reviewed commit, named in `scripts/ytdlp-cookies-reviewed`.

## What is tested where

- Linux Chromium v10 and v11, meta versions 23 and 24, Firefox schemas 15 to 17, and Safari's file
  format run on every platform in CI against synthetic stores. The tests set `sys.platform` to
  `"linux"`, and replace the OS keyring with a stub that fails the test if it is reached.
- **Run by hand, not in CI: the Secret Service.** `./dev live` has a real browser save cookies with its
  key in a real gnome-keyring, and reads them without `XDG_CURRENT_DESKTOP`. Run it before a release that
  changes how a store is read. On 2026-12-21, on Debian 13, it passed with Chromium 156, Chrome 159, Edge
  159, and Brave 1.101.
- **Untested on a real KDE desktop: KWallet.** The tests put scripts in place of `dbus-send` and
  `kwallet-query`.
- **Run by hand, not in CI: the Keychain and Safari.** On 2026-12-21, on a Mac, jarlift read a real
  Chrome profile with its key from the Keychain, and a real Safari store. Chrome's values passed the
  checks in "How a Chromium value is checked". Safari's format has no such check, and only the cookie
  names were looked at. In CI, the tests stub the Keychain with a known Safe Storage password and
  decrypt synthetic macOS v10 values (1003 PBKDF2 iterations).
- **Untested on a real Mac:** a refused Keychain prompt, and Safari's Full Disk Access denial. The
  test for the denial raises `EACCES` with a 0000 file mode. macOS gives `EPERM` without Full Disk
  Access, and jarlift maps both to `FullDiskAccessDenied`.

## Not in v0.1

jarlift v0.1 does not have these:

- A disk cache or a save function.
- Any network request, validation, or refresh.
- Driving or attaching to a browser.
- A read without a domain, or across profiles.
- Windows.
- Another user's profile.
- A container or partitioned cookie.
- A choice of Linux keyring.
- Chromium's v12 values. Their key comes from the Secret portal, which Chromium has for sandboxed
  environments such as Flatpak. A selected one raises `Undecryptable`.
- Arc and other Chromium browsers that [docs/api.md](docs/api.md) does not list.
- A logger.
