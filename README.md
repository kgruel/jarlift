# jarlift

Read one domain's cookies from a local browser profile, in memory.

jarlift is a thin layer over yt-dlp's cookie module. It finds the browser's cookie store, takes a
private snapshot that includes the SQLite write-ahead log, selects one domain's rows, and decrypts
only those. It returns a read-only mapping whose `repr` never shows a value. When a selected cookie
cannot be decrypted, it raises instead of returning the rest.

## Install

jarlift needs Python 3.12 or later on macOS or Linux.

```bash
uv add jarlift
```

## Use

```python
import subprocess

import jarlift

jar = jarlift.read("chrome", domain="reddit.com", names={"reddit_session"})
jar["reddit_session"]                        # the value
jar.header("https://www.reddit.com/api/me")  # the Cookie header a browser would send
jar                                          # Jar(domain='reddit.com', browser='chrome', names=['reddit_session'])

with jarlift.netscape_file(jar) as path:     # for a tool that takes a cookie file
    subprocess.run(["yt-dlp", "--cookies", str(path), "https://www.reddit.com/..."], check=True)
```

`read(browser, *, domain, names=None, profile=None)` returns a `Jar`:

- `domain` is required. It selects the domain and its subdomains. A one-label name such as `com` is refused.
- `names` keeps only the listed cookie names. It is a filter, not a requirement: check `name in jar`.
- `profile` is a profile name (`"Profile 1"`) or a path to a profile directory. None means `Default` for Chromium browsers and the only profile for Firefox. For Safari, it is the path of `Cookies.binarycookies`.

`Jar` is a `Mapping[str, str]` from cookie name to value. `jar[name]` raises `AmbiguousCookie` when the
name is set on more than one domain or path. `jar.cookies()` returns every `Cookie` in store order: creation
order for Chromium and Firefox, file order for Safari and `read_file`.
`Jar(cookies, domain=...)` builds a jar directly, for tests that fake `read`.

`read_file(path, *, domain, names=None)` reads a Netscape cookie file that you exported. It refuses a
symlink, a file another user owns, and a file that the group or others can read or write.

## Browsers

The `Browser` type lists the names `read` accepts.

| `browser` | Store | Platforms |
|---|---|---|
| `chrome`, `chromium`, `brave`, `edge`, `opera`, `vivaldi`, `whale` | `Network/Cookies` or `Cookies` in the profile | macOS, Linux |
| `firefox` | `cookies.sqlite` in the profile | macOS, Linux |
| `safari` | `Cookies.binarycookies` | macOS |

On macOS, Chromium's key comes from the browser's "Safe Storage" Keychain item, which can prompt the
first time. On Linux, the v11 key comes from the Secret Service or KWallet. jarlift asks the keyring
only when a selected cookie needs it.

## Errors

Every error is a `JarliftError` with a stable `kind`. Error text names cookies, domains and paths,
never a value.

| Class | `kind` | Raised when |
|---|---|---|
| `Unsupported` | `unsupported` | The platform is not macOS or Linux, the browser is unknown, or Safari is read off macOS. |
| `NoStore` | `no-store` | The profile or its cookie database does not exist. |
| `AmbiguousProfile` | `ambiguous-profile` | Firefox has several profiles and `profile` is None. |
| `PermissionDenied` | `permission-denied` | The operating system refused to read the store. |
| `FullDiskAccessDenied` | `fda-denied` | macOS refused to read Safari's store. Grant Full Disk Access. |
| `UnsafePath` | `unsafe-path` | The store is a symlink, leaves the profile, is not a regular file, or belongs to another user. |
| `KeyringDenied` | `keyring-denied` | The keyring gave no key for a selected encrypted cookie. |
| `Undecryptable` | `undecryptable` | A selected cookie could not be decrypted. `error.names` lists it. |
| `StoreBusy` | `store-busy` | The store changed during each of three copies. |
| `StoreUnreadable` | `store-unreadable` | The file is not a cookie store this version can read. |
| `AmbiguousCookie` | `ambiguous-cookie` | `jar[name]` matched several cookies. |

Bad arguments raise `ValueError` or `TypeError`: no domain, an empty `names`, or a profile name such as `..`.

## Security

- jarlift keeps cookies in memory. It has no cache and no save function.
- It sends no request and drives no browser.
- It writes two kinds of file, both 0600 in a new 0700 directory, whatever the umask. The first kind is the
  snapshot of the store, removed before `read` returns. The second is the `netscape_file`, removed when the
  `with` block exits.
- yt-dlp gets a logger that discards everything, because its debug lines can hold raw file bytes.

[DESIGN.md](DESIGN.md) explains each choice and lists what jarlift does not do.

## Development

```bash
./dev setup    # .venv on Python 3.12 with the dev tools
./dev lint     # ruff and ty
./dev test     # pytest on 4 workers
./dev check    # lint, then test
```

The tests build synthetic Chromium, Firefox and Safari stores. No test reads a real profile or keyring.
