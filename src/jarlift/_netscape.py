"""The Netscape cookie file format: written for subprocess tools, read from an explicit file."""

from __future__ import annotations

import os
import stat
from collections.abc import Generator, Iterable
from contextlib import contextmanager
from os import PathLike
from pathlib import Path

from ._errors import StoreUnreadable, UnsafePath
from ._files import create_private, open_owned, private_dir, read_all, remove_dir
from ._jar import Cookie, Jar, select

HEADER = "# Netscape HTTP Cookie File\n"
_HTTP_ONLY = "#HttpOnly_"


def _line(cookie: Cookie) -> str:
    domain = cookie.domain if cookie.host_only else "." + cookie.domain
    flag = "FALSE" if cookie.host_only else "TRUE"
    secure = "TRUE" if cookie.secure else "FALSE"
    # 0 marks a session cookie, as curl writes one. A cookie that expired at the Unix epoch is
    # written as expiring a second later, so every reader still sees it as expired.
    expires = "0" if cookie.expires is None else str(cookie.expires or 1)
    return "\t".join((domain, flag, cookie.path, secure, expires, cookie.name, cookie.value)) + "\n"


@contextmanager
def netscape_file(jar: Jar) -> Generator[Path]:
    """Yield the path of a Netscape cookie file holding `jar`, for a tool that takes `--cookies`.

    The file is created 0600 with O_EXCL and O_NOFOLLOW in a new 0700 directory. The directory
    and everything in it is removed when the block exits, also by an exception. A tool such as
    yt-dlp may rewrite the file while it runs; that copy is removed with it.
    """
    text = HEADER + "".join(_line(c) for c in jar.cookies())
    directory = private_dir()
    try:
        path = directory / "cookies.txt"
        with os.fdopen(create_private(path), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        yield path
    finally:
        remove_dir(directory)


def _parse(text: str, path: Path) -> Iterable[Cookie]:
    # Lines end at LF, or CRLF. Not str.splitlines: it also ends a line at U+2028, NEL, form feed
    # and other characters that a cookie value may hold.
    for number, line in enumerate(text.split("\n"), start=1):
        line = line.removesuffix("\r")
        if line.startswith(_HTTP_ONLY):
            line = line.removeprefix(_HTTP_ONLY)
        elif not line.strip() or line.startswith("#"):
            continue
        fields = line.split("\t")
        try:
            if len(fields) != 7:
                raise ValueError
            domain, flag, cookie_path, secure, expires, name, value = fields
            if flag not in ("TRUE", "FALSE") or secure not in ("TRUE", "FALSE"):
                raise ValueError
            if (flag == "TRUE") != domain.startswith("."):
                raise ValueError
            seconds = int(expires)
            yield Cookie(
                name=name,
                value=value,
                domain=domain.removeprefix(".").lower(),
                host_only=flag == "FALSE",
                path=cookie_path,
                secure=secure == "TRUE",
                expires=seconds or None,
            )
        except ValueError:
            raise StoreUnreadable(f"{path} line {number} is not a Netscape cookie line") from None


def read_file(path: str | PathLike[str], *, domain: str, names: Iterable[str] | None = None) -> Jar:
    """Read one domain's cookies from a Netscape cookie file this user owns.

    Refuse a symlink, and a file that the group or others can read or write, as ssh refuses a
    private key. A missing file raises `NoStore`; there is no fallback to a browser.
    """
    target = Path(path)
    fd, info = open_owned(target)
    if stat.S_IMODE(info.st_mode) & 0o077:
        os.close(fd)
        raise UnsafePath(f"{target} has mode {stat.S_IMODE(info.st_mode):04o}; make it 0600")
    try:
        text = read_all(fd).decode("utf-8")
    except UnicodeDecodeError:
        raise StoreUnreadable(f"{target} is not UTF-8") from None
    jar_domain, wanted = select(domain, names)
    chosen = [c for c in _parse(text, target) if wanted(c.domain, c.name)]
    try:
        return Jar(chosen, domain=jar_domain, browser="file", store=target)
    except ValueError as error:  # the same cookie on two lines
        raise StoreUnreadable(f"{target}: {error}") from None
