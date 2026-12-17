# jarlift design

jarlift reads one domain's cookies from a local browser profile, in memory. It takes what yt-dlp
knows about browsers and adds a fresh snapshot, a domain boundary, a refusal of partial jars, and
secret-free text. The public names are in [docs/api.md](docs/api.md).

## Guarantees

Each guarantee names the tests that hold it.

1. **One domain.** `read` needs a `domain` of two or more labels. A jar holds that domain and its
   subdomains, and nothing else. Rows outside the selection are never decrypted. (`test_jar.py`,
   `test_chromium.py`, `test_safari_and_platforms.py`)
2. **No partial jar.** When a selected Chromium value does not decrypt, or the value, name, host, or
   path of a selected row is not UTF-8, `read` raises `Undecryptable` with the cookie names. A
   selected row with NULL or a number where a cookie holds text, or text where it holds a number,
   raises `StoreUnreadable`. Safari is stricter, as described under "Safari". (`test_chromium.py`
   J2, `test_corrupt_stores.py`, `test_safari_and_platforms.py`)
3. **Fresh cookies.** A cookie written after the browser's last WAL checkpoint is read.
   (`test_chromium.py`, `test_firefox.py`, the machines in `test_store_machine.py`)
4. **Private files.** jarlift creates files only through `_files.py`: 0600 files with `O_CREAT`,
   `O_EXCL`, and `O_NOFOLLOW`, inside a 0700 `mkdtemp` directory, whatever the umask. Each directory
   is removed on exit, also after an exception. (`test_netscape.py` J3, `test_chromium.py`, and the
   writers ratchet in `test_ratchets.py`)
5. **No secret in text.** No `repr`, `str`, or exception text holds a cookie value. Exceptions from a
   keyring or a parser are raised `from None`, so a traceback does not show them. (`test_hygiene.py`,
   `test_jar.py`)
6. **The store stays in the profile.** jarlift opens a store without following a symlink, refuses a
   symlink anywhere below the profile directory, a symlink loop, a file that is not a regular file
   (a FIFO is refused without blocking), and a file another user owns. (`test_chromium.py`, `test_netscape.py`)
7. **No network, no process, no logging.** `src/` imports none of them, and only `_ytdlp.py` imports
   yt-dlp. yt-dlp starts a process only to ask the OS keyring. (`test_ratchets.py`)
8. **The keyring is asked only when needed.** A read that selects no encrypted cookie, or only v10
   cookies on Linux, never calls the keyring. On macOS only a selected v10 cookie asks the Keychain,
   once per read. (`test_chromium.py`)

## Files, keys, and logging

jarlift keeps cookies in memory. It has no cache and no save function. The only files it writes are
the store snapshot, removed before `read` returns, and the `netscape_file`, removed when its `with`
block exits.

On macOS, Chromium's key comes from the browser's "Safe Storage" Keychain item. macOS can show a
prompt for that item the first time jarlift reads it. On Linux, the v11 key comes from the Secret Service or KWallet.

yt-dlp gets a logger that discards everything, because its debug lines can hold raw file bytes.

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

## Why jarlift decrypts Chromium values itself

yt-dlp's `decrypt` cannot report a wrong key. Its PKCS#7 unpad does not check the padding bytes, so a
value decrypted with the wrong key usually comes back as an empty or garbled string, not `None`.
`test_ytdlp_contract.py` records this: more than 40 of 50 wrong-key values are accepted. yt-dlp's
`extract_cookies_from_browser` also drops every value that does return `None`, and reports only a
store-wide count in a log line.

So jarlift takes the derived keys from yt-dlp's decryptor and decrypts with three checks. The padding
must be valid. From meta version 24, the first 32 bytes must be the SHA-256 of the row's `host_key`,
which is Chromium's own check. The text must be UTF-8. Before meta version 24 there is no domain hash,
and a wrong key passes the two other checks with low but nonzero probability.

## Why the WAL is copied and the `-shm` is not

yt-dlp copies the main database file only, so it misses every cookie written since the last
checkpoint, for Chromium and for Firefox (`test_ytdlp_contract.py`). jarlift copies `-wal` with it.

The `-shm` file is the WAL's shared-memory index. SQLite's Unix VFS truncates it and rebuilds it
from the WAL when the first connection opens a database, so a copied `-shm` is never read. A test
run during design opened a copy beside a random `-shm` and read the WAL rows correctly.

## Partitioned and container cookies

Chromium rows with a `top_frame_site_key`, and Firefox rows with any `originAttributes`, are left
out. Those are partitioned third-party cookies, container cookies, and first-party-isolated cookies.
A first-party request does not send them, and including them would give one name two values.

## Safari

yt-dlp parses `Cookies.binarycookies`. When a record is not UTF-8, yt-dlp skips it with a warning and
cannot say which domain it belonged to. jarlift counts those warnings and raises `Undecryptable` for
any skipped record, since it cannot rule out that the record was the domain's. This refuses a read
that might be complete. The alternative returns a partial jar without knowing it.

## The yt-dlp pin

jarlift reads private parts of `yt_dlp.cookies`: the browser path tables, the decryptor classes, and
their derived-key attributes. yt-dlp is pinned to one release in `pyproject.toml`.
`test_ratchets.py` lists every yt-dlp name and attribute jarlift reads.
`test_ytdlp_contract.py` checks them against the installed release, and runs J4: yt-dlp's Linux
decryptor decrypts a fixed v10 vector. To move the pin, install the new release and run the suite.

The pin has a cost. An application that also uses yt-dlp for downloads must use the same release.

## What is tested where

- Linux Chromium v10 and v11, meta versions 23 and 24, Firefox schemas 15 to 17, and Safari's file
  format run on every platform in CI against synthetic stores. The tests set `sys.platform` to
  `"linux"`, and replace the OS keyring with a stub that fails the test if it is reached.
- **Untested on a real Mac: the Keychain.** jarlift builds yt-dlp's Mac decryptor and takes its v10
  key. The tests stub the Keychain with a known Safe Storage password and decrypt synthetic macOS v10
  values (1003 PBKDF2 iterations), but no test reads a real Keychain or a value a real browser wrote.
- **Untested on a real Mac:** Safari's Full Disk Access denial. The test raises `EACCES` with a 0000
  file mode. macOS gives `EPERM` without Full Disk Access, and jarlift maps both to `FullDiskAccessDenied`.

## Not in v0.1

jarlift v0.1 does not have these:

- A disk cache or a save function.
- Any network request, validation, or refresh.
- Driving or attaching to a browser.
- A read without a domain, or across profiles.
- Windows.
- Another user's profile.
- A container or partitioned cookie.
- A choice of Linux keyring backend. yt-dlp picks one from the desktop environment.
- Arc and other Chromium browsers that yt-dlp does not list.
- A logger.
