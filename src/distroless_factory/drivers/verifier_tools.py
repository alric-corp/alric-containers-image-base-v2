"""``VerifierTools`` over local processes: KI-20 part 1, CL-14 §5.1 under the owner's decision on L-20.

Each ``run`` starts one process, ``[*prefix, *call.arguments]``. The prefix of each tool is
fixed at construction: the absolute path of the pinned executable, possibly behind an
interpreter. The process gets:

- an environment built here from nothing: ``PATH`` from the construction; ``HOME`` and
  ``DOCKER_CONFIG`` pointing to a new, empty directory; ``AWS_EC2_METADATA_DISABLED=true``;
  and the call's secrets, which can only be the temporary AWS session credentials
  (``SESSION_CREDENTIALS``). Nothing is inherited from this process: with ``env``, the given
  mapping is used "instead of the default behavior of inheriting the current process'
  environment" (Python ``subprocess``). The AWS SDK of the tools honours
  ``AWS_EC2_METADATA_DISABLED`` (SDK for Go V2, AWS SDKs reference guide), so a call without
  credentials never falls back to an instance role;
- that same directory as working directory, so no ``.trivyignore`` or ``trivy.yaml`` of the
  operator applies;
- standard input from ``DEVNULL``: no secret goes through standard input;
- a hard timeout: "the child process will be killed and waited for" (``subprocess.run``),
  and the call raises ``ToolTimedOut``.

The directory never receives a secret, not even for an instant: it only keeps the user's
configuration away (owner's decision on L-20). Before the tool starts, the directory is:

1. sealed: made read-only for its owner (``SEALED_MODE``), so an entry can be neither
   created nor removed in it;
2. probed: this process tries to create an entry and must be refused. If it is not refused
   (a privileged process, a permissive file system), nothing is proven: the tool is not run
   and the call raises ``ToolIsolationUnproven``;
3. stamped: its state (device, inode, mode, links, modification and change times, number
   of entries) is kept, and the run waits until the file system stamps a change of a
   scratch file later than that state, so that any later change in the directory carries a
   later time even where timestamps are coarse. If the clock does not move within
   ``_CLOCK_ATTEMPTS`` changes, the tool is not run either.

After the tool ends, the state is read again. ``ToolCompletion.isolated_untouched`` is true
only when it is the same: an entry created and removed during the run, a change of mode
to write and back, or a directory replaced, all change the change time, which an
unprivileged process cannot set back (POSIX ``utime`` sets it to the current time). Then the
directory is opened again and removed with whatever it holds (``tempfile.TemporaryDirectory``).

What the mechanisms cover, and what they do not:

- Covered: arguments, the environment, standard input and the isolated directory, as built
  here; a write into that directory during the run, kept or removed, is refused by the seal
  or seen by the state comparison.
- Not covered: a tool that writes elsewhere, such as its own temporary files under the
  system temporary directory or the database directory it is given; a grandchild process
  that outlives the kill of the child; a tool that runs with more privilege than this
  process (for example, file capabilities that bypass permissions and set the clock); the
  secret in this process's memory and in the child's environment during the call. The
  owner's decision on L-20 states that last limit; the others are proofs of M3-11, with the
  real tools.
- Unix only.
"""
from pathlib import Path
import subprocess
import tempfile
from typing import NamedTuple

from distroless_factory.adapters.verifier import (
    RESERVED_ENVIRONMENT, SESSION_CREDENTIALS, Tool, ToolCall, ToolCompletion, ToolIsolationUnproven,
    ToolTimedOut, ToolUnavailable,
)

DEFAULT_SEARCH_PATH = '/usr/bin:/bin'
SEALED_MODE = 0o500          # the owner may list and enter the directory, never create or remove in it
_OPEN_MODE = 0o700
_PROBE = '.verifier-write-probe'
_CLOCK_ATTEMPTS = 1_000_000


class _State(NamedTuple):
    device: int
    inode: int
    mode: int
    links: int
    modified_ns: int
    changed_ns: int
    entries: int


class SubprocessVerifierTools:
    """VerifierTools that runs each pinned tool as a child process with a minimal environment."""

    __slots__ = ('_prefixes', '_search_path')

    def __init__(self, tools: tuple[tuple[Tool, tuple[str, ...]], ...], *,
                 search_path: str = DEFAULT_SEARCH_PATH) -> None:
        if not isinstance(tools, tuple) or not tools:
            raise TypeError('tools must be a non-empty tuple of (Tool, command prefix)')
        prefixes = {}
        for item in tools:
            if not isinstance(item, tuple) or len(item) != 2 or not isinstance(item[0], Tool):
                raise TypeError(f'not a (Tool, command prefix) pair: {item!r}')
            tool, prefix = item
            if tool in prefixes:
                raise ValueError(f'{tool} is configured twice')
            if not isinstance(prefix, tuple) or not prefix or not all(
                    isinstance(part, str) and part and '\x00' not in part for part in prefix):
                raise ValueError(f'{tool}: the command prefix must be a non-empty tuple of text')
            if not Path(prefix[0]).is_absolute():
                raise ValueError(f'{tool}: the executable must be an absolute path')
            prefixes[tool] = prefix
        if not isinstance(search_path, str) or not search_path or '\x00' in search_path:
            raise ValueError('the search path must be non-empty text')
        self._prefixes = prefixes
        self._search_path = search_path

    def run(self, call: ToolCall) -> ToolCompletion:
        if not isinstance(call, ToolCall):
            raise TypeError(f'call must be a ToolCall, got {call!r}')
        prefix = self._prefixes.get(call.tool)
        if prefix is None:
            raise ToolUnavailable(f'{call.tool} is not configured')
        names = set(call.secrets.names())
        if names & RESERVED_ENVIRONMENT or not names <= set(SESSION_CREDENTIALS):
            raise ValueError('a secret takes a name other than the temporary AWS session credentials')
        completed = failure = None
        untouched = False
        with tempfile.TemporaryDirectory(prefix='verifier-') as name:
            isolated = Path(name)
            sealed = _seal(isolated)
            if sealed is None or not _clock_after(sealed.changed_ns):
                failure = ToolIsolationUnproven(f'{call.tool}: the isolated directory could not be sealed')
            else:
                environment = {'PATH': self._search_path, 'HOME': name, 'DOCKER_CONFIG': name,
                               'AWS_EC2_METADATA_DISABLED': 'true', **dict(call.secrets.items())}
                try:
                    completed = subprocess.run([*prefix, *call.arguments], env=environment, cwd=name,
                                               stdin=subprocess.DEVNULL, capture_output=True,
                                               timeout=call.timeout_seconds, check=False, close_fds=True)
                except subprocess.TimeoutExpired:
                    failure = ToolTimedOut(f'{call.tool} did not end within {call.timeout_seconds} s')
                except OSError:
                    failure = ToolUnavailable(f'{call.tool} could not be started')
                finally:
                    environment.clear()
                untouched = _state(isolated) == sealed
            _reopen(isolated)
        # Raised outside the handler: the exception carries no context with the tool's output.
        if failure is not None:
            raise failure
        return ToolCompletion(completed.returncode, completed.stdout, completed.stderr, untouched)


def _state(directory):
    """What a change inside ``directory`` would alter, or None when it cannot be read."""
    try:
        found = directory.stat()
        entries = sum(1 for _ in directory.iterdir())
    except OSError:
        return None
    return _State(found.st_dev, found.st_ino, found.st_mode, found.st_nlink, found.st_mtime_ns,
                  found.st_ctime_ns, entries)


def _seal(directory):
    """The state of ``directory`` made read-only, when this process provably can no longer write in it."""
    try:
        directory.chmod(SEALED_MODE)
    except OSError:
        return None
    probe = directory / _PROBE
    try:
        probe.touch(exist_ok=False)
    except PermissionError:
        state = _state(directory)
        if state is None or state.mode & 0o7777 != SEALED_MODE or state.entries:
            return None
        return state
    except OSError:
        return None
    try:
        probe.unlink()
    except OSError:
        pass
    return None  # this process still writes there: the seal proves nothing


def _clock_after(moment_ns):
    """True once the file system stamps a change later than ``moment_ns`` (a scratch file's change time)."""
    with tempfile.TemporaryDirectory(prefix='verifier-clock-') as scratch:
        mark = Path(scratch) / 'clock'
        for _ in range(_CLOCK_ATTEMPTS):
            mark.touch()
            if mark.stat().st_ctime_ns > moment_ns:
                return True
    return False


def _reopen(directory):
    """Writable again for its owner, so the cleanup can remove whatever a tool left."""
    try:
        directory.chmod(_OPEN_MODE)
    except OSError:
        pass
