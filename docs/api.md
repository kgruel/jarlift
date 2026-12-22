# API reference

Import everything from `jarlift`. The design behind each rule is in [DESIGN.md](../DESIGN.md).

## `read`

`read(browser, *, domain, names=None, profile=None) -> Jar`

Reads the cookies of one domain and its subdomains from one browser profile.

- `browser`: a `Browser` name from the table below.
- `domain`: required. A one-label name such as `com` is refused.
- `names`: keeps only the listed cookie names. It is a filter, not a requirement, so check `name in jar`.
- `profile`: a profile name (`"Profile 1"`) or a path to a profile directory. None means `Default` for Chromium browsers and the only profile for Firefox. For Safari, `profile` is the path of `Cookies.binarycookies`.

Raises a `JarliftError` subclass when the read fails. Bad arguments raise `ValueError` or `TypeError` instead, for example no domain, an empty `names`, or a profile name such as `..`.

## `Browser`

The type of the names `read` accepts.

| `browser` | Store | Platforms |
|---|---|---|
| `chrome`, `chromium`, `brave`, `edge`, `opera`, `vivaldi`, `whale` | `Network/Cookies` or `Cookies` in the profile | macOS, Linux |
| `firefox` | `cookies.sqlite` in the profile | macOS, Linux |
| `safari` | `Cookies.binarycookies` | macOS |

## `Jar`

`Jar(cookies, domain=...)`. A `Mapping[str, str]` from cookie name to value. Build one directly in tests that fake `read`. Its `repr` shows the domain, the browser, and the cookie names, never a value.

`jar[name]` is the value. It raises `AmbiguousCookie` when the name is set on more than one domain or path.

### `Jar.cookies() -> tuple[Cookie, ...]`

Every `Cookie` in store order: creation order for Chromium and Firefox, and file order for Safari and `read_file`.

### `Jar.header(url, *, now=None) -> str`

The `Cookie` header a browser would send to `url`, longer paths first and ties in store order. It is empty when no cookie matches. `now` is Unix seconds, and None means the current time. Raises `ValueError` when `url` is not http or https with a host.

## `Cookie`

One cookie, as a frozen dataclass with `name`, `value`, `domain`, `host_only`, `path`, `secure`, and `expires`. `domain` is lower case with no leading dot. `expires` is Unix seconds, or None for a session cookie. Its `repr` shows no value.

### `Cookie.matches(scheme, host, path, now) -> bool`

True when a browser would send this cookie with a request for `path` on `host` over `scheme` at Unix time `now`. The rules are those of RFC 6265 section 5.4, which check the host, the path, `secure`, and `expires`.

## `netscape_file`

`netscape_file(jar)`: a context manager that yields the `Path` of a Netscape cookie file. The file is 0600 in a 0700 directory. The directory is removed when the block exits.

## `read_file`

`read_file(path, *, domain, names=None) -> Jar`

Reads a Netscape cookie file that you exported. Refuses a symlink, a file another user owns, and a file that the group or others can read or write.

## `JarliftError`

Base class of every error below. `read` and `read_file` raise these when a read fails, and raise `ValueError` or `TypeError` for bad arguments. Each error has a stable `kind`. Error text names cookies, domains, and paths, never a value.

### `Unsupported`

`kind` is `unsupported`. Raised when the platform is not macOS or Linux, the browser is unknown, or Safari is read off macOS.

### `NoStore`

`kind` is `no-store`. Raised when the profile, its cookie database, or the `read_file` file does not exist.

### `AmbiguousProfile`

`kind` is `ambiguous-profile`. Raised when Firefox has several profiles and `profile` is None.

### `PermissionDenied`

`kind` is `permission-denied`. Raised when the operating system refuses to read the store.

### `FullDiskAccessDenied`

`kind` is `fda-denied`. Raised when macOS refuses to read Safari's store. Grant the process Full Disk Access. It is a subclass of `PermissionDenied`.

### `UnsafePath`

`kind` is `unsafe-path`. Raised when the store is a symlink, leaves the profile, is not a regular file, or belongs to another user. `read_file` also raises it for a file that the group or others can read or write.

### `KeyringDenied`

`kind` is `keyring-denied`. Raised when no OS keyring gives a password for a selected encrypted cookie.

### `Undecryptable`

`kind` is `undecryptable`. Raised when a selected cookie cannot be decrypted. `error.names` lists each such cookie.

### `StoreBusy`

`kind` is `store-busy`. Raised when the store changes during each of three copies.

### `StoreUnreadable`

`kind` is `store-unreadable`. Raised when the file is not a cookie store this version can read.

### `AmbiguousCookie`

`kind` is `ambiguous-cookie`. Raised when `jar[name]` matches several cookies.
