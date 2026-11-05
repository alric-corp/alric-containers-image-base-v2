"""``VerifierTools`` over local processes: KI-20 part 1, CL-14 §5.1 under the owner's decision on L-20.

No run starts without its proofs (owner's decision of 2026-11-04 on the third BLOCKED): a
run needs E5, that the process reaches no host but the destination registry, since any
process can reach the network, the version reads included; and E1, that the secret reaches
no file, when it receives the secret. This driver declares neither
(``declared_proofs`` is empty): nothing in it confines a process. So ``run`` refuses every
call with ``ToolProofUndeclared``, after the checks of the call and its pairs (F4) and before
it creates the isolated directory or starts a process. No process, no write, no connection:
the refusal prevents the effects; it proves nothing about a process, since none exists.
Letting a run start needs a confinement of the process by the operating system that proves
E1 and E5, a separate decision of the owner.

What follows is what a run gets when its proofs are declared, which only a test stand-in does
today. Each ``run`` starts one process, ``[*prefix, *call.arguments]``. The prefix of each
tool is fixed at construction: the absolute path of the pinned executable, possibly behind an
interpreter. The process gets:

- an environment built here from nothing: ``PATH`` from the construction; ``HOME`` and
  ``DOCKER_CONFIG`` pointing to a new, empty directory; ``AWS_EC2_METADATA_DISABLED=true``;
  and the call's secrets. These are the pairs read once from the call and checked again with
  the rule of ``SecretEnvironment`` (``secret_pairs``): only the temporary AWS session
  credentials (``SESSION_CREDENTIALS``) or none, so never a reserved name; the environment is
  built from that same tuple. A ``ToolCall`` or a ``SecretEnvironment`` of a subclass, which
  could answer one way to the check and another to the build, is refused before anything
  starts (F4). Nothing is inherited from this process: with ``env``, the given
  mapping is used "instead of the default behavior of inheriting the current process'
  environment" (Python ``subprocess``). The AWS SDK of the tools honours
  ``AWS_EC2_METADATA_DISABLED`` (SDK for Go V2, AWS SDKs reference guide), so a call without
  credentials never falls back to an instance role;
- that same directory as working directory, so no ``.trivyignore`` or ``trivy.yaml`` of the
  operator applies;
- standard input from ``DEVNULL``: no secret goes through standard input;
- a hard timeout: "the child process will be killed and waited for" (``subprocess.run``),
  and the call raises ``ToolTimedOut``.

The directory keeps the user's configuration away (owner's decision on L-20). It is meant to
receive nothing, and its mechanisms differ: the seal prevents a plain write, while a write by a
process that reopens the directory (its owner may) happens and is only detected afterwards,
by the state comparison. Before the tool starts, the directory is:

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

What the run proves, in ``ToolCompletion``, and what it does not:

- ``isolated_untouched``: as above. Arguments, the environment and standard input are as
  built here; a write into the isolated directory during the run, kept or removed, is
  refused by the seal (a plain write) or seen afterwards by the state comparison (a write
  after reopening it).
- ``secret_never_written``: true only for a run that received no secret, which has nothing
  to write. For a run with a secret it is false: nothing here confines a write outside the
  isolated directory (E1).
- ``registry_contact_confined``: always false. Nothing here confines the process's
  connections, and the flags of the scan are controls, never a proof (owner's decision on
  L-20, E5).
- Not covered, so not claimed:
  - a write elsewhere, such as the database directory given to the scan, the system
    temporary directory (``TMPDIR`` is not set, so a Go tool uses ``/tmp``), or any path
    the user can write;
  - any connection;
  - a descendant process that outlives the child, or acts after the second read of the
    state;
  - a tool with more privilege than this process (for example, file capabilities that
    bypass permissions and set the clock);
  - the secret in this process's memory and in the child's environment during the call,
    which is the limit the owner's decision states.

  For a run that starts, proving the first two needs a confinement of the process by the
  operating system, an architecture this driver does not have; that is why it starts none.
  The real tools remain the M3-11 proof.
- Unix only.
"""
from pathlib import Path
import subprocess
import tempfile
from typing import NamedTuple

from distroless_factory.adapters.verifier import (
    Proof, Tool, ToolCall, ToolCompletion, ToolIsolationUnproven, ToolProofUndeclared, ToolTimedOut,
    ToolUnavailable, secret_pairs,
)

DEFAULT_SEARCH_PATH = '/usr/bin:/bin'
SEALED_MODE = 0o500          # the owner may list and enter the directory, never create or remove in it
_OPEN_MODE = 0o700
_PROBE = '.verifier-write-probe'
_CLOCK_ATTEMPTS = 1_000_000
# The proofs this driver establishes for a run before it starts: none, since nothing here
# confines a process (owner's decision of 2026-11-04). Only a test stand-in replaces it.
_DECLARED_PROOFS = frozenset()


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

    @property
    def declared_proofs(self) -> frozenset:
        """The proofs this driver establishes for every run before it starts: none."""
        return _DECLARED_PROOFS

    def run(self, call: ToolCall) -> ToolCompletion:
        if type(call) is not ToolCall:
            raise TypeError('call must be a ToolCall itself, not a subclass')
        prefix = self._prefixes.get(call.tool)
        if prefix is None:
            raise ToolUnavailable(f'{call.tool} is not configured')
        # F4: one read of the pairs, checked with the constructor's rule; the environment below
        # is built from this tuple and nothing else. TypeError or ValueError before anything starts.
        pairs = secret_pairs(call.secrets)
        # F3-R2: no run starts without its proofs declared; with this driver's, none starts.
        required = {Proof.REGISTRY_CONTACT_CONFINED}   # E5: any process this driver starts can reach the network
        if pairs:
            required.add(Proof.SECRET_NEVER_WRITTEN)   # E1: this run would hold the secret
        undeclared = required - self.declared_proofs
        if undeclared:
            raise ToolProofUndeclared(f'{call.tool} was not run: this driver declares no proof of '
                                      + ' or '.join(sorted(proof.value for proof in undeclared)))
        completed = failure = None
        untouched = False
        with tempfile.TemporaryDirectory(prefix='verifier-') as name:
            isolated = Path(name)
            sealed = _seal(isolated)
            if sealed is None or not _clock_after(sealed.changed_ns):
                failure = ToolIsolationUnproven(f'{call.tool}: the isolated directory could not be sealed')
            else:
                environment = {'PATH': self._search_path, 'HOME': name, 'DOCKER_CONFIG': name,
                               'AWS_EC2_METADATA_DISABLED': 'true', **dict(pairs)}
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
        # E1 holds trivially without a secret, and is never claimed with one; E5 is never claimed.
        return ToolCompletion(completed.returncode, completed.stdout, completed.stderr, untouched,
                              secret_never_written=not pairs, registry_contact_confined=False)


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
