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
- ``registry_contact_confined``: false without a proven confinement. Nothing else here confines
  the process's connections, and the flags of the scan are controls, never a proof (owner's
  decision on L-20, E5). With a proven confinement (option B, ``SubprocessVerifierTools``), it
  is true only when ``proven()`` returns exactly ``True`` both before the run and after it.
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
import os
from pathlib import Path
import subprocess
import tempfile
from typing import NamedTuple

from distroless_factory.adapters.verifier import (
    Proof, Tool, ToolCall, ToolCompletion, ToolIsolationUnproven, ToolProofUndeclared, ToolTimedOut,
    ToolUnavailable, secret_pairs,
)

# X-4 (CL-14 §4.2, item 4, and §12): the single source of the verifier's pins, each bound to
# its release asset by SHA-256. Each pin is written as the tool reports its own version, which
# is what the verifier compares: cosign ``gitVersion``, with the ``v``; Trivy ``Version``,
# without it. The promote-dev workflow checks each downloaded asset against its SHA-256 before it
# installs the tool. What each hash covers:
# - COSIGN_SHA256: the release asset ``cosign-linux-amd64`` of COSIGN_PIN, which is the binary;
# - TRIVY_SHA256: the release asset ``trivy_<TRIVY_PIN>_Linux-64bit.tar.gz``, which is the archive
#   the binary is extracted from, not the extracted binary.
# Not covered: other platforms; a binary swapped after the workflow's check and before the run
# (CL-14 §4.2, item 4); this module checks no hash itself. composition.py imports the two pins
# (#74), and promote-dev.yml imports all four from the CLI it installs from the same commit
# (#88). The test of this module allows no copy elsewhere in the package, and the workflow's test
# none in promote-dev.yml. sign-dev.yml (the cosign pin and its SHA-256) and
# build-scan-publish-dev.yml (the Trivy pin) still keep their own copies.
COSIGN_PIN = 'v3.1.3'
COSIGN_SHA256 = '4629c757b7618056f8ddd7e2625ae9fdd94c0372a65049520bc7d9df9efc7f71'
TRIVY_PIN = '0.76.2'
TRIVY_SHA256 = 'bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf'

DEFAULT_SEARCH_PATH = '/usr/bin:/bin'
SEALED_MODE = 0o500         # the owner may list and enter the directory, never create or remove in it
_OPEN_MODE = 0o700
_PROBE = '.verifier-write-probe'
_CLOCK_ATTEMPTS = 1_000_000
# The proofs this driver establishes for a run before it starts: none, since nothing here
# confines a process (owner's decision of 2026-11-04). Only a test stand-in replaces it.
_DECLARED_PROOFS = frozenset()


def _default_no_network_wrapper():
    """``sudo unshare --net -- setpriv ...`` that creates the netns as root and drops to this uid.

    On a hosted ubuntu-24.04 runner ``kernel.apparmor_restrict_unprivileged_userns=1`` makes an
    unprivileged ``unshare --net --map-root-user`` fail with "Operation not permitted" (GitHub
    actions/runner-images#10443, workaround only; the PR that would change the default was closed).
    Creating the network namespace as root (``sudo unshare --net``) and then dropping to the
    runner's own uid/gid with ``setpriv`` works with or without that restriction and touches no
    sysctl. The tool runs unprivileged over the no-network namespace, and still reads the Trivy
    database and trusted root that were installed with sudo (world-readable).
    """
    return ('/usr/bin/sudo', '/usr/bin/unshare', '--net', '--', '/usr/bin/setpriv',
            f'--reuid={os.getuid()}', f'--regid={os.getgid()}', '--init-groups', '--')


class NoNetworkNamespaceConfinement:
    """Run a process in a new network namespace left with only loopback — no route out (option B).

    Mechanism: the process is wrapped in ``sudo unshare --net -- setpriv --reuid=<uid>
    --regid=<gid> --init-groups --``. A fresh network namespace starts with only a loopback device
    that is *down*, and no default route; nothing in the wrapped command brings up an interface or
    adds a route. The namespace is created as root (so the AppArmor restriction on unprivileged
    user namespaces does not block it) and the tool then drops to the runner's own uid/gid, so it
    runs unprivileged. The tool (Trivy or cosign) has no way to reach any host — E5 by
    construction, not by an allowlist to check afterwards — and it runs over the pre-fetched local
    OCI layout with no credential. ``proven()`` is true once the mechanism is verified present on
    the runner by ``preflight``, which runs the wrapper over ``ip route show`` and asserts the run
    succeeded, the routing table is empty, only ``lo`` is present and the inner uid is not 0; any
    deviation leaves the confinement unproven. The class carries that verified flag.

    What it does not cover: a tool with a capability that creates an interface or a route inside
    the namespace (none of the pinned tools do, and the tool runs as the unprivileged runner uid);
    a descendant that outlives the tool; the host that served the layers during the *pre-fetch*
    (that is a separate, signed-API step outside this confined process); and the kernel/unshare
    implementation itself. It confines the network only: the isolated-directory and secret
    handling are the driver's.
    """

    __slots__ = ('_wrapper', '_verified')

    def __init__(self, wrapper: tuple[str, ...] | None = None, *, verified: bool = False) -> None:
        wrapper = _default_no_network_wrapper() if wrapper is None else wrapper
        if not isinstance(wrapper, tuple) or not wrapper or not all(
                isinstance(part, str) and part and '\x00' not in part for part in wrapper):
            raise ValueError('wrapper must be a non-empty tuple of text')
        if type(verified) is not bool:
            raise TypeError('verified must be a bool')
        self._wrapper = wrapper
        self._verified = verified

    def wrap(self, argv, environment=None):
        """``argv`` prefixed with the no-network wrapper, rebuilding ``environment`` after the drop.

        ``sudo`` resets the environment (``env_reset``: HOME=/root, SUDO_*), so the env the driver
        built would never reach the tool. After ``unshare`` and ``setpriv`` drop to the runner uid,
        ``/usr/bin/env -i K=V ...`` re-establishes exactly the driver's environment and nothing
        else, so the documented guarantee (PATH, an empty HOME/DOCKER_CONFIG in the isolated dir,
        ``AWS_EC2_METADATA_DISABLED``, the call's secrets, and no inheritance) holds inside the
        confinement. ``environment`` None keeps the bare wrapper (used only where no env is needed).
        """
        if not environment:
            return (*self._wrapper, *argv)
        assignments = tuple(f'{key}={value}' for key, value in environment.items())
        return (*self._wrapper, '/usr/bin/env', '-i', *assignments, *argv)

    def proven(self) -> bool:
        """Whether the no-network mechanism was verified present on this runner before the run."""
        return self._verified

    # The probe prints one field per line: ``R=`` the route table (its own newlines folded to ``;``
    # so an empty table gives exactly ``R=``), ``L=`` the comma-joined interface names, ``U=`` the
    # effective uid. Each printf ends the line itself, so an empty command substitution never
    # collapses two fields onto one line (the defect of the earlier ``printf R=`` with no newline).
    _PROBE_SCRIPT = (
        "printf 'R=%s\\n' \"$(/sbin/ip -o route show | /usr/bin/tr '\\n' ';')\"; "
        "printf 'L=%s\\n' \"$(/sbin/ip -o link show | /usr/bin/awk -F': ' '{print $2}' | /usr/bin/paste -sd, -)\"; "
        "printf 'U=%s\\n' \"$(/usr/bin/id -u)\"")

    @classmethod
    def preflight(cls, wrapper: tuple[str, ...] | None = None, *,
                  probe_argv: tuple[str, ...] = ('/bin/sh', '-c', _PROBE_SCRIPT),
                  runner=subprocess.run):
        """Build a confinement whose ``verified`` reflects an actual no-network check on this runner.

        It runs the wrapper over a probe that prints the routing table (``R=``), the interface
        names (``L=``) and the effective uid (``U=``) inside the namespace. ``verified`` is true
        only when the wrapper exits 0 **and** the routing table is empty, the only interface is
        ``lo``, and the uid is not 0 (``setpriv`` dropped the privilege). A fresh ``--net``
        namespace has only a down loopback and no route; any route, any other interface, a non-zero
        exit, or a uid of 0 means the namespace or the drop did not hold, and E5 is not claimed. No
        ``|| true`` hides a failure: the exit status is required to be 0.

        ``runner`` and ``probe_argv`` are injected so a test can feed a namespace that still has a
        route (or a failing unshare) without privileges; in the workflow the defaults run the real
        check. ``wrapper`` defaults to the sudo+setpriv form.
        """
        wrapper = _default_no_network_wrapper() if wrapper is None else wrapper
        verified = False
        try:
            completed = runner((*wrapper, *probe_argv), stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=30, check=False)
        except (OSError, subprocess.SubprocessError):
            return cls(wrapper, verified=False)
        if completed.returncode == 0:
            verified = _no_network_probe_holds(completed.stdout)
        return cls(wrapper, verified=verified)


def _no_network_probe_holds(stdout: bytes) -> bool:
    """True when the probe output shows an empty route table, only ``lo``, and a non-root uid.

    The probe prints one field per line. ``R=`` carries the route table with its newlines folded to
    ``;``, so an empty table is exactly ``R=`` (any content means a route leaked). ``L=`` is the
    comma-joined interface names. All three lines must be present, or the probe did not run as
    expected and nothing is proven.
    """
    routes = links = uid = None
    for line in stdout.decode('utf-8', 'replace').splitlines():
        if line.startswith('R='):
            routes = line[2:].strip().strip(';')
        elif line.startswith('L='):
            links = [name for name in line[2:].strip().strip(',').split(',') if name]
        elif line.startswith('U='):
            uid = line[2:].strip()
    return routes == '' and links == ['lo'] and uid not in (None, '', '0')


class _State(NamedTuple):
    device: int
    inode: int
    mode: int
    links: int
    modified_ns: int
    changed_ns: int
    entries: int


class SubprocessVerifierTools:
    """VerifierTools that runs each pinned tool as a child process with a minimal environment.

    Confinement (option B of opcoes-e5-e1.md): an optional injected ``NetworkConfinement`` runs
    the process with no network (a network namespace left with only the loopback, no default
    route). This driver declares ``REGISTRY_CONTACT_CONFINED`` (E5) only when that confinement is
    proven: when its ``proven()`` returns exactly ``True``, which for
    ``NoNetworkNamespaceConfinement`` means the preflight proved the namespace (X-3, CL-14 §12).
    A confinement that is merely present is not a proof. With an unproven one, as without one,
    the driver declares nothing, and ``run`` refuses every call before it creates the isolated
    directory or starts a process. ``SECRET_NEVER_WRITTEN`` (E1) holds only for a run that
    received no secret. Option B's offline scan and verify over the pre-fetched local layout take
    no credential, so they need no secret. A run that still carried a secret would need E1 proven
    for a held credential, which this network confinement does not establish. The driver never
    declares E1, so that run is refused.
    """

    __slots__ = ('_prefixes', '_search_path', '_confinement')

    def __init__(self, tools: tuple[tuple[Tool, tuple[str, ...]], ...], *,
                 search_path: str = DEFAULT_SEARCH_PATH, confinement=None) -> None:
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
        if confinement is not None and not (hasattr(confinement, 'wrap') and hasattr(confinement, 'proven')):
            raise TypeError('confinement must expose wrap(argv) and proven() or be None')
        self._prefixes = prefixes
        self._search_path = search_path
        self._confinement = confinement

    @property
    def declared_proofs(self) -> frozenset:
        """The proofs this driver establishes before a run. Without a proven confinement, none.
        With one, only ``REGISTRY_CONTACT_CONFINED`` (E5).

        X-3 (CL-14 §12, §9bis.2 rule 1): E5 is declared only when the confinement's ``proven()``
        returns exactly ``True``. ``False``, ``None``, any other truthy value, and a confinement
        that is only present all declare nothing. An exception raised by ``proven()`` propagates,
        and nothing starts. Each reading asks the confinement again.

        ``SECRET_NEVER_WRITTEN`` (E1) is never declared, so a run that carries a secret, whose
        ``_needed`` includes E1, is refused upstream: a network confinement does not prove a held
        credential reaches no file. A run without a secret does not need E1 (``_needed`` omits it),
        so option B's offline scan and verify — which take no credential — run under E5 alone, and
        this driver sets ``secret_never_written`` true for them because there was no secret.
        """
        base = _DECLARED_PROOFS
        if self._confinement is None or self._confinement.proven() is not True:
            return base
        return base | frozenset({Proof.REGISTRY_CONTACT_CONFINED})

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
                argv = [*prefix, *call.arguments]
                if self._confinement is not None:
                    # Run with no network (a namespace with only loopback, no default route). The
                    # environment is rebuilt inside the confinement (env -i after setpriv), because
                    # sudo's env_reset would otherwise discard the env passed to subprocess.run.
                    argv = list(self._confinement.wrap(argv, environment))
                try:
                    completed = subprocess.run(argv, env=environment, cwd=name,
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
        # E5 is claimed only when the confinement proves the run reached no network (only loopback,
        # no route); without a confinement it is never claimed. The run started on one reading of
        # proven() (the declaration above). This second reading, after the run, must also return
        # exactly True (X-3); either reading failing leaves E5 unclaimed. E1 holds trivially
        # without a secret, and this driver never runs a secret-carrying run under the network
        # confinement (not declared), so secret_never_written is simply "there was no secret".
        confined = self._confinement is not None and self._confinement.proven() is True
        return ToolCompletion(completed.returncode, completed.stdout, completed.stderr, untouched,
                              secret_never_written=not pairs, registry_contact_confined=confined)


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
