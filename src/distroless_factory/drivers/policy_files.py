"""``PolicySource`` over a ``policies/`` directory on the local disk (CL-08 §9).

The reader only reads: it never opens for writing, never creates, removes, renames or
changes a file, never lists a directory and keeps no cache, so every ``read`` reads the
disk again; ``FilePolicies`` is what reads each file once. It uses ``os.lstat``,
``os.open`` (``O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC``), ``os.fstat``, ``os.read``
and ``os.close``, never the ``open`` builtin.

What the mechanisms cover, and what they do not:

- ``os.lstat`` refuses a symbolic link, directory, FIFO, socket or device as the file,
  and a ``promotion/`` that is no real directory; the root itself may be, or lie under,
  a symbolic link, because only the components below it are examined.
- ``O_NOFOLLOW`` refuses a link put in place of the file after ``lstat`` (it covers the
  last component only), and ``O_NONBLOCK`` keeps a FIFO swapped in at that moment from
  blocking the open; ``fstat`` then refuses anything that is not a regular file.
- Not atomic: replacing ``promotion/`` with a link between its ``lstat`` and the
  ``open`` is not detected. Whoever can do that in the operator's checkout can also
  edit the files (CL-08 §9.2).
- ``MAX_POLICY_BYTES`` bounds what is read even if the file grows after ``fstat``: at
  most one byte more than the limit is ever read.
- Unix only; the flags were probed on macOS (CL-08 F05, F20). Windows is not supported.
"""
import hashlib
import os
import stat
from pathlib import Path

from distroless_factory.adapters.file_policies import MAX_POLICY_BYTES, POLICY_FILES, PolicyFile
from distroless_factory.adapters.policy_codec import PolicyConfigurationError, PolicyErrorCode

_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class PolicyDirectory:
    """PolicySource over a policies/ directory: reads only, never follows a symbolic link below the root."""

    __slots__ = ('_root',)

    def __init__(self, root: str | os.PathLike[str]) -> None:
        if not isinstance(root, (str, os.PathLike)):
            raise TypeError(f'the policies root must be a path, got {root!r}')
        path = Path(root)
        if not path.is_absolute():
            raise ValueError(f'the policies root must be absolute, got {os.fspath(root)!r}')
        self._root = path

    @property
    def root(self) -> Path:
        return self._root

    def read(self, name: str) -> PolicyFile:
        """The exact bytes of ``name`` and their SHA-256, or PolicyConfigurationError naming it."""
        if not isinstance(name, str) or name not in POLICY_FILES:
            raise ValueError(f'not a policy file name: {name!r}')
        directory, _, _ = name.rpartition('/')
        if directory:
            self._require_directory(name, directory)
        path = self._root / name
        try:
            status = os.lstat(path)
        except FileNotFoundError as error:
            raise _refusal(PolicyErrorCode.MISSING_FILE, name, 'the file does not exist') from error
        except OSError as error:
            raise _refusal(PolicyErrorCode.UNREADABLE_FILE, name,
                           f'cannot examine the file: {_reason(error)}') from error
        if not stat.S_ISREG(status.st_mode):
            raise _refusal(PolicyErrorCode.NOT_A_REGULAR_FILE, name, f'not a regular file ({_file_type(status)})')
        try:
            descriptor = os.open(path, _FLAGS)
        except FileNotFoundError as error:
            raise _refusal(PolicyErrorCode.MISSING_FILE, name, 'the file disappeared before opening') from error
        except OSError as error:
            raise _refusal(PolicyErrorCode.UNREADABLE_FILE, name, f'cannot open the file: {_reason(error)}') from error
        try:
            content = _read_descriptor(descriptor, name)
        finally:
            os.close(descriptor)
        return PolicyFile(name, content, hashlib.sha256(content).hexdigest())

    def _require_directory(self, name, directory):
        try:
            status = os.lstat(self._root / directory)
        except FileNotFoundError as error:
            raise _refusal(PolicyErrorCode.MISSING_FILE, name, f'the directory {directory}/ does not exist') \
                from error
        except OSError as error:
            raise _refusal(PolicyErrorCode.UNREADABLE_FILE, name,
                           f'cannot examine the directory {directory}/: {_reason(error)}') from error
        if not stat.S_ISDIR(status.st_mode):
            raise _refusal(PolicyErrorCode.NOT_A_REGULAR_FILE, name,
                           f'{directory}/ is not a real directory ({_file_type(status)})')

    def __repr__(self):
        return f'PolicyDirectory({os.fspath(self._root)!r})'


def _read_descriptor(descriptor, name):
    try:
        status = os.fstat(descriptor)
    except OSError as error:
        raise _refusal(PolicyErrorCode.UNREADABLE_FILE, name,
                       f'cannot examine the open file: {_reason(error)}') from error
    if not stat.S_ISREG(status.st_mode):
        raise _refusal(PolicyErrorCode.NOT_A_REGULAR_FILE, name,
                       f'the open file is not a regular file ({_file_type(status)})')
    if status.st_size > MAX_POLICY_BYTES:
        raise _refusal(PolicyErrorCode.FILE_TOO_LARGE, name,
                       f'{status.st_size} bytes, more than {MAX_POLICY_BYTES}')
    chunks, total = [], 0
    while True:
        try:
            chunk = os.read(descriptor, MAX_POLICY_BYTES + 1 - total)
        except OSError as error:
            raise _refusal(PolicyErrorCode.UNREADABLE_FILE, name, f'cannot read the file: {_reason(error)}') from error
        if not chunk:
            return b''.join(chunks)
        chunks.append(chunk)
        total += len(chunk)
        if total > MAX_POLICY_BYTES:
            raise _refusal(PolicyErrorCode.FILE_TOO_LARGE, name,
                           f'more than {MAX_POLICY_BYTES} bytes were read')


def _reason(error):
    """The system's reason without the path, which stays in ``__cause__``."""
    return error.strerror or type(error).__name__


def _refusal(code, name, detail):
    return PolicyConfigurationError(code, name, detail)


def _file_type(status):
    mode = status.st_mode
    for check, label in ((stat.S_ISLNK, 'symbolic link'), (stat.S_ISDIR, 'directory'),
                         (stat.S_ISFIFO, 'FIFO'), (stat.S_ISSOCK, 'socket'),
                         (stat.S_ISCHR, 'character device'), (stat.S_ISBLK, 'block device'),
                         (stat.S_ISREG, 'regular file')):
        if check(mode):
            return label
    return 'unknown file type'
