"""Policy sources and documents for the CL-08 tests (CL-08 §11.1).

``MemoryPolicySource`` is a ``PolicySource`` over a dictionary name -> bytes: it computes
the SHA-256 with ``hashlib``, records every ``read`` and raises ``MISSING_FILE`` for an
absent name. It models the source contract only and proves nothing about the disk
reader, which ``tests/unit/drivers/test_policy_files.py`` covers.

The four initial documents are the exact bytes of CL-08 §5.4, §6.4 and §7.5;
``INITIAL_SHA256`` holds the digests the contract gives for them. The HOM document is the
one of the amendment of 2026-11-21 (D51, #233): no soak. ``documents_for(world)``
writes the policies, producers and quarantine of a ``usecase_fakes.World`` as V2 policy
files, with the soak in whole hours.
"""
from datetime import timedelta
import hashlib
import json

from distroless_factory.adapters.file_policies import (
    PRODUCERS_FILE, QUARANTINE_FILE, PolicyFile, promotion_file,
)
from distroless_factory.adapters.policy_codec import PolicyConfigurationError, PolicyErrorCode
from distroless_factory.lifecycle.model import Environment

DEV_FILE = promotion_file(Environment.DEV)
HOM_FILE = promotion_file(Environment.HOM)

DEV_DOCUMENT = (
    b'{\n'
    b'  "policy": "promotion",\n'
    b'  "schema_version": 1,\n'
    b'  "environment": "DEV",\n'
    b'  "enabled": true,\n'
    b'  "units": [\n'
    b'    {"unit": "go1-26", "members": ["go1-26", "go1-26-dev"]},\n'
    b'    {"unit": "python3-14", "members": ["python3-14", "python3-14-dev"]}\n'
    b'  ],\n'
    b'  "soak_hours": 0\n'
    b'}\n'
)
HOM_DOCUMENT = (
    b'{\n'
    b'  "policy": "promotion",\n'
    b'  "schema_version": 1,\n'
    b'  "environment": "HOM",\n'
    b'  "enabled": false,\n'
    b'  "units": [],\n'
    b'  "soak_hours": 0\n'
    b'}\n'
)
PRODUCERS_DOCUMENT = (
    b'{\n'
    b'  "policy": "producers",\n'
    b'  "schema_version": 1,\n'
    b'  "producers": [\n'
    b'    {\n'
    b'      "repository": "alric-corp/alric-containers-image-base-v2",\n'
    b'      "repository_id": 1424800881,\n'
    b'      "owner_id": 178685987\n'
    b'    }\n'
    b'  ]\n'
    b'}\n'
)
QUARANTINE_DOCUMENT = (
    b'{\n'
    b'  "policy": "quarantine",\n'
    b'  "schema_version": 1,\n'
    b'  "entries": []\n'
    b'}\n'
)
INITIAL_DOCUMENTS = {
    DEV_FILE: DEV_DOCUMENT,
    HOM_FILE: HOM_DOCUMENT,
    PRODUCERS_FILE: PRODUCERS_DOCUMENT,
    QUARANTINE_FILE: QUARANTINE_DOCUMENT,
}
# Sizes and SHA-256 published in CL-08 §5.4, §6.4 and §7.5 (F14).
INITIAL_SIZES = {DEV_FILE: 264, HOM_FILE: 129, PRODUCERS_FILE: 213, QUARANTINE_FILE: 69}
INITIAL_SHA256 = {
    DEV_FILE: '12ec6e5d8412087e53cd4b4d34eb94c764fe79c512169b63e7e2395b147ed7e4',
    HOM_FILE: 'e13de55704209eebdbe28398331fff575951366169db931eca9e4c658dd06494',
    PRODUCERS_FILE: 'b8c78a184efd990752d522799e2ae444efb85a8aede40936af351dc4ea92794d',
    QUARANTINE_FILE: '00266fda6755350f4e0c3660478a16489fa9db2f9af143c260aadf4319198506',
}
QUARANTINE_REASON = 'Quarantined by the use-case test.'
QUARANTINE_AUTHOR = 'owner'
QUARANTINE_DATE = '2026-10-19'


class MemoryPolicySource:
    """A PolicySource over name -> bytes; ``reads`` lists every name asked, in order."""

    def __init__(self, documents):
        self.documents = dict(documents)
        self.reads = []

    def read(self, name):
        self.reads.append(name)
        if name not in self.documents:
            raise PolicyConfigurationError(PolicyErrorCode.MISSING_FILE, name, 'absent from the memory source')
        content = self.documents[name]
        return PolicyFile(name, content, hashlib.sha256(content).hexdigest())


def dumps(value):
    """A policy document as UTF-8 bytes, indented, with a final newline."""
    return json.dumps(value, indent=2, ensure_ascii=False).encode('utf-8') + b'\n'


def documents_for(world):
    """The V2 policy files that describe the policies, producers and quarantine of ``world``."""
    documents = {}
    for environment in Environment:
        policy = world.policy[environment]
        hours, rest = divmod(policy.soak, timedelta(hours=1))
        if rest:
            raise ValueError(f'{environment} soak {policy.soak} is not a whole number of hours')
        documents[promotion_file(environment)] = dumps({
            'policy': 'promotion', 'schema_version': 1, 'environment': environment.value,
            'enabled': policy.enabled,
            'units': [{'unit': unit.value, 'members': list(unit.unit.members)} for unit in policy.units],
            'soak_hours': hours,
        })
    documents[PRODUCERS_FILE] = dumps({
        'policy': 'producers', 'schema_version': 1,
        'producers': [{'repository': producer.repository, 'repository_id': producer.repository_id,
                       'owner_id': producer.owner_id} for producer in world.producers],
    })
    documents[QUARANTINE_FILE] = dumps({
        'policy': 'quarantine', 'schema_version': 1,
        'entries': [{'digest': digest, 'reason': QUARANTINE_REASON, 'author': QUARANTINE_AUTHOR,
                     'date': QUARANTINE_DATE} for digest in sorted(world.quarantine)],
    })
    return documents
