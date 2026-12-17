# jarlift

Read one domain's cookies from a local browser profile, in memory.

jarlift is a thin layer over yt-dlp's cookie module. It snapshots the browser's cookie store, selects
one domain's rows, and decrypts only those. It returns a read-only mapping whose `repr` never shows a
value. If a selected cookie cannot be decrypted, it raises instead of returning the rest.

## Install

jarlift needs Python 3.12 or later on macOS or Linux.

```bash
uv add jarlift
```

## Use

```python not-runnable: it reads a real Chrome profile and runs yt-dlp
import subprocess

import jarlift

jar = jarlift.read("chrome", domain="reddit.com", names={"reddit_session"})
jar["reddit_session"]                        # the value
jar.header("https://www.reddit.com/api/me")  # the Cookie header a browser would send

with jarlift.netscape_file(jar) as path:     # for a tool that takes a cookie file
    subprocess.run(["yt-dlp", "--cookies", str(path), "https://www.reddit.com/..."], check=True)
```

## Documents

- [docs/api.md](https://github.com/kgruel/jarlift/blob/v0.1.0/docs/api.md): every public name, the supported browsers, and the error kinds.
- [DESIGN.md](https://github.com/kgruel/jarlift/blob/v0.1.0/DESIGN.md): the guarantees, how a read works, and what jarlift does not do.
- [CHANGELOG.md](https://github.com/kgruel/jarlift/blob/v0.1.0/CHANGELOG.md): what changed in each release.

## Development

```bash
./dev setup    # .venv on Python 3.12 with the dev tools
./dev check    # lint, then test
./dev          # list every command
```
