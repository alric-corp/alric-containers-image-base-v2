"""Doubles and builders for the ArtifactVerifier tests (KI-20 part 1, CL-14 increment 1).

The tool outputs come from ``tests/fixtures/verifier`` (reproduced with cosign v3.1.3 and
Trivy 0.74.0, or shaped after the Trivy documentation; see its PROVENANCE.json). Every
secret here is a synthetic marker, never a credential. No double touches the network, a
registry or AWS.
"""
import base64
import codecs
from dataclasses import dataclass, field
import json
from pathlib import Path
from urllib.parse import quote

from distroless_factory.adapters.verifier import (
    Conclusion, IndexObservation, PlatformScan, Proof, SecretEnvironment, Tool, ToolCall, ToolCompletion,
    ToolPins, ToolsArtifactVerifier, VerifierDestination,
)
from distroless_factory.catalog.units import catalog_artifacts
from distroless_factory.lifecycle.identity import BuildTag, ProducerIdentity, ReleaseId
from distroless_factory.lifecycle.model import Environment, ImageCandidate

FIXTURES = Path(__file__).resolve().parents[2] / 'fixtures' / 'verifier'
REGISTRY = 'registry.example.test'
DATABASE_DIRECTORY = '/nonexistent/verifier-database'
PINS = ToolPins(cosign='v3.1.3', trivy='0.74.0')
PRODUCER = ProducerIdentity('factory/v2', 101, 10)
PLATFORMS = ('linux/amd64', 'linux/arm64')
# Synthetic markers in place of secrets: never credentials, never sent anywhere.
MARKERS = ('k20-marker-access-key-id', 'k20-marker-secret-access-key', 'k20-marker-session-token')
SECRET_NAMES = ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN')


def fixture(name):
    return (FIXTURES / name).read_bytes()


def digest(number):
    return f'sha256:{number:064x}'


def candidate(artifact='go1-26', number=1, stamp='031126-1200', release='r200-a1'):
    return ImageCandidate(artifact, digest(number), BuildTag(stamp, ReleaseId.parse(release)))


def repositories():
    return tuple((artifact, f'image-base-{artifact}') for artifact in catalog_artifacts())


def destination(environment=Environment.DEV, registry=REGISTRY):
    return VerifierDestination(environment, registry, repositories())


def reference_of(image, registry=REGISTRY):
    return f'{registry}/image-base-{image.artifact}@{image.digest}'


def completion(stdout=b'', exit_code=0, stderr=b'', isolated_untouched=True, secret_never_written=True,
               registry_contact_confined=True):
    """A run with every proof a transport can report, unless told otherwise.

    These doubles stand for a transport with a mechanism for each guarantee, which the
    process driver does not have: they are the positive control of the adapter's checks,
    never evidence that E1 or E5 holds.
    """
    return ToolCompletion(exit_code, stdout, stderr, isolated_untouched, secret_never_written,
                          registry_contact_confined)


def trivy_version(version='0.74.0', database=None, *, without_database=False):
    """``trivy version --format json`` as reproduced; ``database`` overrides VulnerabilityDB."""
    document = json.loads(fixture('trivy-version-with-database.json'))
    document['Version'] = version
    if without_database:
        document.pop('VulnerabilityDB')
    elif database is not None:
        document['VulnerabilityDB'] = database
    return json.dumps(document).encode() + b'\n'


def cosign_version(git_version='v3.1.3'):
    document = json.loads(fixture('cosign-version.json'))
    document['gitVersion'] = git_version
    return json.dumps(document, indent=2).encode() + b'\n'


def trivy_report(reference, platform, *, artifact_name=None, schema=2, vulnerabilities=None, os_family='wolfi',
                 variant=None):
    text = fixture('trivy-report.json').decode()
    os_name, architecture, *_ = platform.split('/')
    text = text.replace('@REFERENCE@', artifact_name if artifact_name is not None else reference)
    text = text.replace('@OS@', os_name).replace('@ARCHITECTURE@', architecture)
    document = json.loads(text)
    document['SchemaVersion'] = schema
    document['Metadata']['OS']['Family'] = os_family
    if variant is not None:
        document['Metadata']['ImageConfig']['variant'] = variant
    if vulnerabilities is not None:
        document['Results'][0]['Vulnerabilities'] = vulnerabilities
    return json.dumps(document).encode()


def key_of(call):
    """('cosign', 'version'), ('trivy', 'version') or ('trivy', 'image', <platform>)."""
    if call.arguments[0] == 'image':
        return call.tool.value, 'image', call.arguments[call.arguments.index('--platform') + 1]
    return call.tool.value, call.arguments[0]


class ScriptedTools:
    """VerifierTools double: answers each kind of call from a script, logs every call.

    An answer is a ``ToolCompletion``, an exception to raise, a callable of the call, or a
    list of those consumed in order (the last one repeats). It declares both proofs before
    every run (``declared_proofs``), as a transport with a mechanism for each would: the
    positive control of the adapter's checks, never evidence that E1 or E5 holds.
    """

    def __init__(self, answers=None, declared_proofs=frozenset(Proof)):
        self.declared_proofs = declared_proofs
        self.calls = []
        self.answers = {('cosign', 'version'): completion(cosign_version()),
                        ('trivy', 'version'): completion(trivy_version())}
        self.answers.update(answers or {})

    def run(self, call):
        assert isinstance(call, ToolCall)
        self.calls.append(call)
        key = key_of(call)
        answer = self.answers.get(key)
        if answer is None and key[1] == 'image':
            answer = lambda current: completion(trivy_report(current.arguments[-1], key[2]))  # noqa: E731
        if isinstance(answer, list):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        if isinstance(answer, BaseException):
            raise answer
        return answer(call) if callable(answer) else answer

    def scans(self):
        return [call for call in self.calls if call.arguments[0] == 'image']


@dataclass
class Index:
    """IndexReader double: the candidate's digest and PLATFORMS unless told otherwise."""

    platforms: tuple = PLATFORMS
    absent: bool = False
    answer_digest: str | None = None
    answer: object = None
    error: Exception | None = None
    calls: list = field(default_factory=list)

    def read_index(self, environment, artifact, requested):
        self.calls.append((environment, artifact, requested))
        if self.error is not None:
            raise self.error
        if self.answer is not None:
            return self.answer
        if self.absent:
            return None
        return IndexObservation(environment, artifact, self.answer_digest or requested, self.platforms)


@dataclass
class Trust:
    conclusion: object = Conclusion(True)
    error: Exception | None = None
    calls: list = field(default_factory=list)

    def check(self, environment, producer, image, reference):
        self.calls.append((environment, producer, image, reference))
        if self.error is not None:
            raise self.error
        return self.conclusion


@dataclass
class Judge:
    conclusion: object = Conclusion(True)
    error: Exception | None = None
    calls: list = field(default_factory=list)

    def judge(self, environment, image, scans):
        assert all(isinstance(scan, PlatformScan) for scan in scans)
        self.calls.append((environment, image, scans))
        if self.error is not None:
            raise self.error
        return self.conclusion


@dataclass
class Credentials:
    """RegistryCredentials double with synthetic markers in place of secrets.

    ``names`` replaces the variable names (built through ``SecretEnvironment``, which refuses
    any other name); ``answer`` replaces the whole answer.
    """

    error: BaseException | None = None
    names: tuple | None = None
    answer: object = None
    calls: list = field(default_factory=list)

    def child_environment(self, environment):
        self.calls.append(environment)
        if self.error is not None:
            raise self.error
        if self.answer is not None:
            return self.answer
        return SecretEnvironment(tuple(zip(self.names or SECRET_NAMES, MARKERS)))


def verifier(*, tools=None, index=None, trust=None, judge=None, credentials=None, destinations=None, pins=PINS,
             local_layout=None, unchecked=False):
    """A verifier with every double; ``unchecked`` leaves the trust check and the judge out."""
    tools = ScriptedTools() if tools is None else tools
    index = Index() if index is None else index
    if not unchecked:
        trust = Trust() if trust is None else trust
        judge = Judge() if judge is None else judge
    credentials = Credentials() if credentials is None else credentials
    built = ToolsArtifactVerifier(destinations or (destination(),), index=index, tools=tools, pins=pins,
                                  database_directory=DATABASE_DIRECTORY, trust=trust, judge=judge,
                                  credentials=credentials, local_layout=local_layout)
    return built, tools, index, trust, judge, credentials


def derivatives(secret):
    """Reversible forms of ``secret`` a diagnostic could carry: each one decodes back to it."""
    raw = secret.encode()
    forms = {secret, secret[::-1], codecs.encode(secret, 'rot13'), quote(secret, safe=''),
             raw.hex(), raw.hex().upper(), base64.b16encode(raw).decode()}
    for encode in (base64.b64encode, base64.urlsafe_b64encode, base64.b32encode, base64.b85encode):
        text = encode(raw).decode()
        forms.update({text, text.rstrip('=')})
    return tuple(sorted(forms))


DERIVED = tuple(form for marker in MARKERS for form in derivatives(marker))


def contains_marker(value, seen=None, needles=MARKERS):
    """True when a needle is reachable from ``value``: attributes, slots, containers, exceptions."""
    seen = set() if seen is None else seen
    if id(value) in seen:
        return False
    seen.add(id(value))
    again = lambda item: contains_marker(item, seen, needles)  # noqa: E731
    if isinstance(value, (str, bytes)):
        text = value.decode('utf-8', 'replace') if isinstance(value, bytes) else value
        return any(needle in text for needle in needles)
    if isinstance(value, (int, float, bool, type(None), Tool, Environment)):
        return False
    if isinstance(value, dict):
        return any(again(key) or again(item) for key, item in value.items())
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(again(item) for item in value)
    if isinstance(value, BaseException):
        parts = [value.args, str(value), repr(value), value.__cause__, value.__context__]
        return any(again(part) for part in parts)
    if isinstance(value, SecretEnvironment):
        return again(value.items())
    found = []
    for name in getattr(type(value), '__slots__', ()):
        if hasattr(value, name):
            found.append(getattr(value, name))
    found.extend(getattr(value, '__dict__', {}).values())
    return any(again(item) for item in found) or again(repr(value))


def contains_derivative(value):
    """True when a marker or a reversible form of one (``derivatives``) is reachable from ``value``."""
    return contains_marker(value, needles=DERIVED)
