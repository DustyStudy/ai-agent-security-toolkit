"""Create files and directories with an explicit mode, so a umask of 000 cannot widen them.

``open(path, "w")``, ``Path.write_text`` and ``Path.mkdir`` create with 0666/0777 less the
umask: under a service's umask 000 that is world-writable. These pass the intended mode
instead. The umask still applies, and it only ever narrows the mode. A file that already
exists keeps its mode (only :func:`write_atomic` replaces it with a new file).
"""

from __future__ import annotations

import contextlib
import errno
import os
import uuid
from pathlib import Path
from typing import IO, Any

PRIVATE = 0o600  # secrets, keys, session and replay state
LOG = 0o640  # audit and other logs
PUBLIC = 0o644  # reports, SARIF, signatures, public keys
PRIVATE_DIR = 0o700
PUBLIC_DIR = 0o755

_BINARY = getattr(os, "O_BINARY", 0)  # Windows: no CRLF translation below Python's own


def make_dirs(path: str | os.PathLike[str], mode: int = PRIVATE_DIR) -> None:
    """``mkdir -p`` where every directory it creates gets ``mode``, parents included
    (``Path.mkdir(parents=True)`` gives them 0777 less the umask). Existing ones are left."""
    path = Path(path)
    if path.is_dir():
        return
    if path.parent != path:
        make_dirs(path.parent, mode)
    try:
        os.mkdir(path, mode)
    except FileExistsError:
        if not path.is_dir():  # a regular file in the way: say so, not "File exists"
            raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), str(path)) from None


def open_fd(
    path: str | os.PathLike[str], mode: int, *, append: bool = False, exclusive: bool = False
) -> int:
    """A write descriptor, the file created with ``mode`` if it is new. Truncates unless
    ``append``; ``exclusive`` fails if the file exists."""
    flags = os.O_WRONLY | os.O_CREAT | _BINARY
    if append:
        flags |= os.O_APPEND
    elif exclusive:
        flags |= os.O_EXCL
    else:
        flags |= os.O_TRUNC
    return os.open(path, flags, mode)


def open_write(
    path: str | os.PathLike[str],
    mode: int,
    *,
    append: bool = False,
    exclusive: bool = False,
    binary: bool = False,
    newline: str | None = None,
) -> IO[Any]:
    """:func:`open_fd` as a file object (text in UTF-8 unless ``binary``)."""
    fd = open_fd(path, mode, append=append, exclusive=exclusive)
    how = ("a" if append else "w") + ("b" if binary else "")
    try:
        if binary:
            return os.fdopen(fd, how)
        return os.fdopen(fd, how, encoding="utf-8", newline=newline)
    except BaseException:
        os.close(fd)
        raise


def write_file(
    path: str | os.PathLike[str], data: str | bytes, mode: int, *, newline: str | None = None
) -> None:
    """``Path.write_text``/``write_bytes``, a new file created with ``mode``."""
    with open_write(path, mode, binary=isinstance(data, bytes), newline=newline) as fh:
        fh.write(data)


def create_key_pair(out: str | os.PathLike[str], private: bytes, public: bytes) -> Path:
    """Write a private key to ``out`` (0600) and its public key to ``<out>.pub`` (0644, the path
    returned). FileExistsError if either is there: a key in place may be in use, and a file or
    link planted at the .pub would let someone else swap the key verifiers trust. Both are
    opened before either is written, so a refusal leaves no private key behind."""
    out = Path(out)
    pub = Path(f"{out}.pub")  # not with_name: it raises ValueError for "" and "."
    fd = open_fd(out, PRIVATE, exclusive=True)
    try:
        pub_fd = open_fd(pub, PUBLIC, exclusive=True)
    except BaseException:
        os.close(fd)
        out.unlink()
        raise
    with os.fdopen(fd, "wb") as fh, os.fdopen(pub_fd, "wb") as pub_fh:
        fh.write(private)
        pub_fh.write(public)
    return pub


def write_atomic(path: str | os.PathLike[str], data: str, mode: int) -> None:
    """Write a new file with ``mode`` beside ``path``, sync it, then rename it into place: a
    crash leaves the old content or the new, and an old file's wider mode is not kept."""
    path = Path(path)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with open_write(tmp, mode, exclusive=True) as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):  # the write error is the one to report
            tmp.unlink()
        raise
