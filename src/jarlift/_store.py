"""A private, consistent snapshot of a browser's SQLite cookie database.

A running browser holds its database open in WAL mode, and a cookie it refreshed minutes ago may
live only in `<db>-wal` until the next checkpoint. The snapshot copies the database and its WAL
into a 0700 directory and opens the copy, which replays the WAL. The `-shm` index is not copied:
SQLite rebuilds it from the WAL when the first connection opens the copy.

The copy is checked against the source before and after: if either file changed meanwhile, it is
taken again, up to `ATTEMPTS` times. The directory is removed when the snapshot closes.
"""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

from ._errors import NoStore, StoreBusy, StoreUnreadable
from ._files import create_private, open_owned, private_dir, remove_dir

ATTEMPTS = 3
_CHUNK = 1 << 20


def copy_file(source: Path, target: Path) -> None:
    """Copy a file this user owns, without following a symlink, to a new 0600 file."""
    fd, _ = open_owned(source)
    try:
        out = create_private(target)
        try:
            while chunk := os.read(fd, _CHUNK):
                rest = memoryview(chunk)
                while rest:  # os.write may write less than it was given
                    rest = rest[os.write(out, rest) :]
        finally:
            os.close(out)
    finally:
        os.close(fd)


def _stamp(path: Path) -> tuple[int, int, int] | None:
    try:
        info = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        return None
    return (info.st_ino, info.st_size, info.st_mtime_ns)


def _wal(path: Path) -> Path:
    return path.with_name(path.name + "-wal")


def _take(db: Path, copy: Path) -> bool:
    """Copy the database and its WAL. True when neither changed while they were copied."""
    before = (_stamp(db), _stamp(_wal(db)))
    for stale in (copy, _wal(copy), copy.with_name(copy.name + "-shm")):
        stale.unlink(missing_ok=True)
    copy_file(db, copy)
    if before[1] is not None:
        try:
            copy_file(_wal(db), _wal(copy))
        except NoStore:  # the browser checkpointed and removed the WAL meanwhile
            return False
    return (_stamp(db), _stamp(_wal(db))) == before


@contextmanager
def snapshot(db: Path) -> Generator[sqlite3.Connection]:
    """Yield a read-only connection to a private copy of `db`, its WAL replayed."""
    directory = private_dir()
    try:
        copy = directory / "cookies.sqlite"
        for _ in range(ATTEMPTS):
            if _take(db, copy):
                break
        else:
            raise StoreBusy(f"{db} changed while it was copied, {ATTEMPTS} times; try again")
        try:
            connection = sqlite3.connect(copy)
        except sqlite3.Error:
            raise StoreUnreadable(f"{db} is not an SQLite database") from None
        try:
            connection.execute("PRAGMA query_only = ON")
            connection.text_factory = bytes
            yield connection
        except sqlite3.Error as error:
            raise StoreUnreadable(
                f"{db} is not a cookie database jarlift can read ({error.sqlite_errorname})"
            ) from None
        finally:
            connection.close()
    finally:
        remove_dir(directory)
