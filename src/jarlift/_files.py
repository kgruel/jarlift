"""Every file jarlift opens, creates or removes goes through here.

Modes are set explicitly after creation, so the result does not depend on the umask.
"""

from __future__ import annotations

import errno
import os
import shutil
import stat
import tempfile
from pathlib import Path

from ._errors import NoStore, PermissionDenied, UnsafePath

# O_NONBLOCK: opening a FIFO with no writer would otherwise block before fstat can refuse it.
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_CREATE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


def private_dir() -> Path:
    """A new directory only this user can enter (0700)."""
    path = tempfile.mkdtemp(prefix="jarlift-")
    os.chmod(path, 0o700)
    return Path(path)


def remove_dir(path: Path) -> None:
    """Remove a directory made by `private_dir` and all it holds. A file someone else already
    removed is not an error; any other failure is raised."""

    def gone(function: object, name: str, error: BaseException) -> None:
        if not isinstance(error, FileNotFoundError):
            raise error

    shutil.rmtree(path, onexc=gone)


def create_private(path: Path) -> int:
    """Create `path` for writing at 0600. Refuse if anything, a symlink included, is already there."""
    fd = os.open(path, _CREATE, 0o600)
    os.fchmod(fd, 0o600)
    return fd


def open_owned(path: Path) -> tuple[int, os.stat_result]:
    """Open a regular file this user owns, for reading, without following a symlink."""
    try:
        fd = os.open(path, _READ)
    except FileNotFoundError:
        raise NoStore(f"{path} does not exist") from None
    except PermissionError:
        raise PermissionDenied(f"the operating system refused to open {path}") from None
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise UnsafePath(f"{path} is a symlink") from None
        raise
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        os.close(fd)
        raise UnsafePath(f"{path} is not a regular file")
    if info.st_uid != os.getuid():
        os.close(fd)
        raise UnsafePath(f"{path} belongs to another user")
    os.set_blocking(fd, True)
    return fd, info


def read_all(fd: int) -> bytes:
    with os.fdopen(fd, "rb") as handle:
        return handle.read()
