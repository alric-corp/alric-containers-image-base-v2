"""Fake tools and builders for the process tests of the verifier (KI-20 part 1, corrections).

Each fake is written by a test into its own temporary directory and run by this
interpreter (``sys.executable -I``). It reads what to do from ``control.json`` next to it,
never from its environment (the environment carries only what the driver puts there), and
reports what it received. Every secret is a synthetic marker. Nothing touches the network,
a registry or AWS: the one connection a fake can open goes to a server of the test on
127.0.0.1. This module holds no test case: the test modules import only these helpers.
"""
import contextlib
import json
from pathlib import Path
import sys
from unittest import mock

from distroless_factory.adapters.verifier import Proof, Tool, ToolCompletion, ToolsArtifactVerifier
from distroless_factory.drivers import verifier_tools
from distroless_factory.drivers.verifier_tools import SubprocessVerifierTools
from tests.unit.adapters.verifier_doubles import (
    DATABASE_DIRECTORY, PINS, Credentials, Index, Judge, Trust, destination, fixture,
)

# Variables the child's own runtime adds at start (PEP 538 locale coercion; macOS), not inherited.
RUNTIME_ADDED = frozenset({'LC_CTYPE', '__CF_USER_TEXT_ENCODING'})
EXPECTED = frozenset({'PATH', 'HOME', 'DOCKER_CONFIG', 'AWS_EC2_METADATA_DISABLED'})
SENTINEL = 'K20_PARENT_SENTINEL'

# A generic fake: reports its arguments, environment, working directory and standard input,
# then does what control.json asks.
FAKE = r'''
import json, os, sys, time
args = sys.argv[1:]
here = os.path.dirname(os.path.abspath(sys.argv[0]))
try:
    with open(os.path.join(here, 'control.json')) as handle:
        control = json.load(handle)
except FileNotFoundError:
    control = {}
config = os.environ.get('DOCKER_CONFIG', '')
secret = os.environ.get('AWS_SECRET_ACCESS_KEY', 'nothing')
seen = {'argv': args, 'env': dict(os.environ), 'cwd': os.getcwd(), 'cwd_entries': sorted(os.listdir('.')),
        'cwd_mode': os.stat('.').st_mode & 0o7777, 'stdin': sys.stdin.read(), 'pid': os.getpid()}
events = {}
if 'pidfile' in control:
    with open(control['pidfile'], 'w') as handle:
        handle.write(str(os.getpid()))

def attempt(name, keep):
    path = os.path.join(config, name)
    try:
        with open(path, 'w') as handle:
            handle.write(secret)
    except PermissionError:
        return 'refused'
    with open(path) as handle:
        on_disk = handle.read() == secret
    if not keep:
        os.unlink(path)
    return 'on disk' if on_disk else 'written'

if 'write' in control:
    events['write'] = attempt(control['write'], keep=True)
if 'transient' in control:
    events['transient'] = attempt(control['transient'], keep=False)
if 'reopen' in control:
    before = os.stat(config)
    os.chmod(config, 0o700)
    events['reopen'] = attempt(control['reopen'], keep=control.get('keep', False))
    os.chmod(config, before.st_mode & 0o7777)
    os.utime(config, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = os.stat(config)
    events['mode_and_mtime_restored'] = (after.st_mode, after.st_mtime_ns) == (before.st_mode, before.st_mtime_ns)
if control.get('replace_directory'):
    os.chdir('/')
    os.rmdir(config)
    os.mkdir(config)
    os.chmod(config, 0o500)
    events['replaced'] = True
if 'sleep' in control:
    time.sleep(float(control['sleep']))
if control.get('print_secret'):
    print(secret, file=sys.stderr)
seen['events'] = events
print(json.dumps(seen))
sys.exit(int(control.get('exit', 0)))
'''

# Fake cosign and Trivy for the end-to-end tests: they print the reproduced outputs, log
# every call, and on a scan do what control.json asks.
FAKE_TOOL = r'''
import base64, json, os, sys
args = sys.argv[1:]
here = os.path.dirname(os.path.abspath(sys.argv[0]))
with open(os.path.join(here, 'outputs.json')) as handle:
    outputs = json.load(handle)
try:
    with open(os.path.join(here, 'control.json')) as handle:
        control = json.load(handle)
except FileNotFoundError:
    control = {}
with open(os.path.join(here, 'calls.jsonl'), 'a') as handle:
    handle.write(json.dumps({'tool': outputs['tool'], 'argv': args, 'env': dict(os.environ),
                             'secret_seen': os.environ.get('AWS_SECRET_ACCESS_KEY') is not None,
                             'cwd': os.getcwd(), 'cwd_entries': sorted(os.listdir('.')),
                             'cwd_mode': os.stat('.').st_mode & 0o7777, 'stdin': sys.stdin.read()}) + '\n')

def event(**found):
    with open(os.path.join(here, 'events.jsonl'), 'a') as handle:
        handle.write(json.dumps(found) + '\n')

if args[0] == 'version':
    if control.get('version_writes'):
        open(os.path.join(os.environ['DOCKER_CONFIG'], 'config.json'), 'w').close()
    if control.get('version_connects'):
        # The reviewer's probe of c69dd17: a version read that reaches the test's own server.
        import socket
        with socket.create_connection(('127.0.0.1', int(control['port'])), timeout=5) as connection:
            connection.sendall(b'k20-synthetic-version-probe')
        event(behaviour='version_connects', connected=True)
    sys.stdout.write(outputs['version'])
    sys.exit(0)
secret = os.environ.get('AWS_SESSION_TOKEN', '')
config = os.environ['DOCKER_CONFIG']
behaviour = control.get('scan', '')
if behaviour == 'reviewer_transient':
    # The reviewer's probe, unchanged in substance: write, read back, remove; any error ends the tool.
    target = os.path.join(config, 'transient-config.json')
    with open(target, 'w') as handle:
        handle.write(secret)
    with open(target) as handle:
        existed = handle.read() == secret
    os.unlink(target)
    event(secret_was_on_disk=existed, remaining_files=sorted(os.listdir('.')))
elif behaviour in ('reopen_transient', 'reopen_keep'):
    before = os.stat(config)
    os.chmod(config, 0o700)
    target = os.path.join(config, 'transient-config.json')
    with open(target, 'w') as handle:
        handle.write(secret)
    with open(target) as handle:
        existed = handle.read() == secret
    if behaviour == 'reopen_transient':
        os.unlink(target)
    os.chmod(config, before.st_mode & 0o7777)
    os.utime(config, ns=(before.st_atime_ns, before.st_mtime_ns))
    event(secret_was_on_disk=existed, remaining_files=sorted(os.listdir(config)))
elif behaviour == 'print_derivatives':
    encoded = base64.b64encode(secret.encode()).decode()
    print(encoded + ' ' + secret.encode().hex())
    print('failure for ' + encoded + ' ' + secret[::-1], file=sys.stderr)
    sys.exit(1)
elif behaviour == 'denied_with_secret':
    print('DENIED: token ' + base64.b64encode(secret.encode()).decode() + ' refused', file=sys.stderr)
    sys.exit(1)
elif behaviour in ('cache_keep', 'cache_remove', 'elsewhere_keep', 'elsewhere_remove'):
    # F3-R of the REVIEW_RESULT BLOCKED on 92cf97c: the secret written outside the isolated
    # directory, into the database directory of --cache-dir or any path the user can write,
    # kept or removed; HOME is never touched, and the report that follows is valid.
    folder = args[args.index('--cache-dir') + 1] if behaviour.startswith('cache_') else control['elsewhere']
    target = os.path.join(folder, 'k20-synthetic-token-%d' % os.getpid())
    with open(target, 'w') as handle:
        handle.write(secret)
    with open(target) as handle:
        existed = handle.read() == secret
    if behaviour.endswith('_remove'):
        os.unlink(target)
    event(behaviour=behaviour, secret_was_on_disk=existed, remaining=os.path.exists(target))
elif behaviour == 'loopback':
    # The reviewer's network probe: a connection to the test's own server on 127.0.0.1.
    import socket
    with socket.create_connection(('127.0.0.1', int(control['port'])), timeout=5) as connection:
        connection.sendall(b'k20-synthetic-network-probe')
    event(behaviour=behaviour, connected=True)
reference = args[-1]
platform = args[args.index('--platform') + 1].split('/')
name = base64.b64encode(secret.encode()).decode() if behaviour == 'report_with_secret' else reference
report = outputs['report'].replace('@REFERENCE@', name).replace('@OS@', platform[0])
sys.stdout.write(report.replace('@ARCHITECTURE@', platform[1]))
'''


def fake_tool(directory, source=FAKE):
    path = Path(directory) / 'fake_tool.py'
    path.write_text(source)
    return (sys.executable, '-I', str(path))


def control(directory, **settings):
    (Path(directory) / 'control.json').write_text(json.dumps(settings))


class LoopbackServer:
    """A server of the test on 127.0.0.1 that records what each connection sends; nothing leaves the host."""

    def __init__(self):
        import socket
        import threading
        self.received, self.stopped = [], threading.Event()
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.bind(('127.0.0.1', 0))
        self.server.listen(4)
        self.server.settimeout(0.2)
        self.port = self.server.getsockname()[1]
        self.thread = threading.Thread(target=self._accept, daemon=True)

    def _accept(self):
        # Ends only on a timeout after the stop, so every connection already queued is read first.
        while True:
            try:
                connection, peer = self.server.accept()
            except TimeoutError:
                if self.stopped.is_set():
                    return
                continue
            with connection:
                connection.settimeout(5)
                self.received.append((peer[0], connection.recv(100)))

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stopped.set()
        self.thread.join(5)
        self.server.close()
        return False


@contextlib.contextmanager
def assumed_declaration():
    """The real driver as if a mechanism let it declare E1 and E5 before a run: a test assumption.

    Replaces the driver's empty declaration for the duration, so that a run starts and the
    tests can see what the child gets (S-1 to S-4, D-6, E2 to E4, the F4 controls). Nothing
    confines that child: it is never evidence that E1 or E5 holds.
    """
    with mock.patch.object(verifier_tools, '_DECLARED_PROOFS', frozenset(Proof)):
        yield


class AssumedConfinement:
    """Stands in for a mechanism that proves E1 and E5, which does not exist here.

    Declares both proofs before every run, lets the real driver run under the same assumption
    (``assumed_declaration``), then declares ``secret_never_written`` and
    ``registry_contact_confined`` on its completion; everything else is the real run's, the
    isolated directory's proof included. Only positive controls use it: it shows that the
    missing declaration is the one reason nothing runs over the real driver alone, and it lets
    every run of a call happen, so the tests of E2 to E5 see each child. It is never evidence
    that E1 or E5 holds.
    """

    declared_proofs = frozenset(Proof)

    def __init__(self, driver):
        self.driver = driver

    def run(self, call):
        with assumed_declaration():
            done = self.driver.run(call)
        return ToolCompletion(done.exit_code, done.stdout, done.stderr, done.isolated_untouched,
                              secret_never_written=True, registry_contact_confined=True)


class EndToEnd:
    """The verifier over the real driver and fake cosign and Trivy printing reproduced outputs.

    ``assumed_confinement`` puts ``AssumedConfinement`` between the verifier and the driver;
    ``no_credentials`` builds the verifier without a credentials provider.
    """

    def __init__(self, root, *, trust=None, judge=None, credentials=None, index=None,
                 database_directory=DATABASE_DIRECTORY, no_credentials=False, assumed_confinement=False):
        self.directories = {}
        tools = []
        for tool, version in ((Tool.COSIGN, fixture('cosign-version.json')),
                              (Tool.TRIVY, fixture('trivy-version-with-database.json'))):
            directory = Path(root) / tool.value
            directory.mkdir()
            (directory / 'outputs.json').write_text(json.dumps({
                'tool': tool.value, 'version': version.decode(), 'report': fixture('trivy-report.json').decode()}))
            self.directories[tool] = directory
            tools.append((tool, fake_tool(directory, FAKE_TOOL)))
        self.trust = Trust() if trust is None else trust
        self.judge = Judge() if judge is None else judge
        self.credentials = None if no_credentials else Credentials() if credentials is None else credentials
        self.driver = SubprocessVerifierTools(tuple(tools))
        transport = AssumedConfinement(self.driver) if assumed_confinement else self.driver
        self.verifier = ToolsArtifactVerifier(
            (destination(),), index=Index() if index is None else index, tools=transport, pins=PINS,
            database_directory=database_directory, trust=self.trust, judge=self.judge,
            credentials=self.credentials)

    def control(self, tool, **settings):
        control(self.directories[tool], **settings)

    def calls(self, tool=None):
        found = []
        for current in (Tool if tool is None else (tool,)):
            log = self.directories[current] / 'calls.jsonl'
            if log.exists():
                found.extend(json.loads(line) for line in log.read_text().splitlines())
        return found

    def scans(self):
        return [call for call in self.calls(Tool.TRIVY) if call['argv'][0] == 'image']

    def events(self):
        log = self.directories[Tool.TRIVY] / 'events.jsonl'
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
