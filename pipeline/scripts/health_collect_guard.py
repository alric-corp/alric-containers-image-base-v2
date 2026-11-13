"""Guard of the AWS operations of the manual health collection (OS-2a-1 of KI-34, #158).

The collection runs the CLI in-process (``plan`` and ``reconcile --mode inspect``) and reads the
catalog through the ports of the composition, with the single pipeline role of the destination. That
role **can write**: nothing here, in IAM or elsewhere, makes it read-only. The read-only behaviour of
the collection is a property of this code and of its tests.

Mechanism. ``install()`` replaces ``botocore.session.Session.create_client`` for the whole process.
Every botocore client created after it, by any session (the boto3 sessions of the drivers, the
credential provider that assumes the role by web identity, the CLI run in-process), gets, first among
the handlers of its ``before-call`` event, ``Guard.check``. botocore emits ``before-call`` in
``BaseClient._make_api_call`` before it builds, signs or sends the request, so an operation the guard
refuses is never signed and never sent. Default deny: a service outside READ_OPERATIONS refuses
every operation, and a call whose service or operation cannot be read is refused. The refusal is
``WriteRefused``, whose message names the service and the operation only: never a parameter, an
identifier or the text of another exception.

What it does not cover: a client created before ``install()`` (so it is installed before the CLI is
imported), a child process, an AWS client that does not come from ``Session.create_client`` (another
library, or ``botocore.client.ClientCreator`` used directly), and code that removes the handler or
puts the original ``create_client`` back. It reads no AWS by itself.

``Guard.seen`` and ``Guard.refused`` record, in memory and in order, the (service, operation) pairs
the handler let through and the ones it refused: closed names, for the measurement of the list and
for the record of the collection.
"""
from types import MappingProxyType

# The reads of the collection, by botocore service name, measured against the offline stand-ins of
# tests/contracts/test_health_collect_guard.py: plan, inspect and the catalog reads use exactly these,
# no more and no fewer. The request of #158 listed ECR BatchGetImage too; no reading of the collection
# uses it (it reads a manifest by digest for write_stable and for the verifier), so it is not allowed.
READ_OPERATIONS = MappingProxyType({
    's3': frozenset({'GetObject', 'ListObjectVersions', 'GetBucketVersioning', 'GetBucketPolicy'}),
    'ecr': frozenset({'DescribeImages', 'DescribeRepositories'}),
    'sts': frozenset({'GetCallerIdentity', 'AssumeRoleWithWebIdentity'}),
})


class WriteRefused(Exception):
    """An AWS operation outside the list of reads was attempted; it was not signed nor sent."""


class Guard:
    """The list of allowed reads and what the handler saw, in order."""

    def __init__(self, allowed):
        self.allowed = MappingProxyType({service: frozenset(names) for service, names in allowed.items()})
        self.seen = []
        self.refused = []

    def check(self, model=None, **_):
        """The ``before-call`` handler: let an allowed read through, refuse anything else."""
        service_model = getattr(model, 'service_model', None)
        service = getattr(service_model, 'service_name', None)
        operation = getattr(model, 'name', None)
        if not (isinstance(service, str) and isinstance(operation, str)):
            self.refused.append((str(service), str(operation)))
            raise WriteRefused('an AWS call whose service or operation cannot be read is refused')
        if operation not in self.allowed.get(service, frozenset()):
            self.refused.append((service, operation))
            raise WriteRefused(f'{service} {operation} is not a read of the health collection')
        self.seen.append((service, operation))

    def attach(self, client):
        """Put the check first among the ``before-call`` handlers of one botocore client."""
        client.meta.events.register_first('before-call', self.check, unique_id='health-collect-guard')
        return client


_INSTALLED = None


def install(allowed=READ_OPERATIONS):
    """Install the guard for the whole process, once; a second call returns the same guard.

    Raises ``RuntimeError`` when the pinned botocore does not have the method it replaces, so a
    collection never runs without its guard.
    """
    global _INSTALLED
    if _INSTALLED is not None:
        return _INSTALLED
    import botocore.session   # the pinned SDK of the CLI venv
    original = getattr(botocore.session.Session, 'create_client', None)
    if not callable(original):
        raise RuntimeError('botocore.session.Session.create_client is missing; the guard cannot be installed')
    guard = Guard(allowed)

    def create_client(self, *args, **kwargs):
        return guard.attach(original(self, *args, **kwargs))

    create_client.__wrapped__ = original
    botocore.session.Session.create_client = create_client
    _INSTALLED = guard
    return guard


def installed():
    """The guard of this process, or None before ``install()``."""
    return _INSTALLED
