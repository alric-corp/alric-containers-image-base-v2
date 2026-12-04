"""D59 HOM retention calculated from proven writes in lock order.

A retirement is irreversible. An asynchronous lifecycle may act at any later
time, even after a runner disappears. Admission must therefore fence every
retired release and every selected manifest before any new publication.
"""
from dataclasses import dataclass
import re

from distroless_factory.lifecycle.hom_promotion import require


RETAINED = 3
RECORD_DAYS = 90
LEDGER_PREFIX = 'v2/HOM/releases/retention-ledger/'
EXPIRATION_TAG = 'factory-hom-retire'
EXPIRE_PREFIXES = ('v2/HOM/receipts/', 'v2/HOM/evidence/', 'v2/HOM/approvals/')
_DIGEST = re.compile(r'sha256:[a-f0-9]{64}')
_HASH = re.compile(r'[a-f0-9]{64}')


@dataclass(frozen=True)
class Activation:
    release: str
    op: str
    indexes: dict
    manifests: dict
    plan_sha: str

    def __post_init__(self):
        require(_HASH.fullmatch(self.release) and _HASH.fullmatch(self.plan_sha)
                and self.indexes and self.indexes.keys() == self.manifests.keys(),
                'invalid HOM retention identity or artifact inventory')
        for artifact, members in self.manifests.items():
            require(self.indexes[artifact] in members and len(set(members)) == len(members)
                    and all(_DIGEST.fullmatch(digest) for digest in members),
                    'invalid HOM retention closure')


class Retention:
    """Projection of the immutable ordered journal. All mutations use the HOM lock."""

    def __init__(self):
        self.sequence = 0
        self.reserved = {}
        self.completed = {}
        self.windows = {}
        self.retired = {}
        self.retirement_sequences = {}
        self.matured = {}
        self.failed = {}
        self.recovering = {}
        self.intents = {}
        self.recovered_ops = set()
        self.aborted_ops = set()
        self.failed_recoveries = {}

    def pending(self):
        return self.recovering.keys() - self.recovered_ops - self.aborted_ops

    def admission(self, item):
        require(item.release not in self.failed and not any(item.op in bound for bound in self.failed.values()),
                'HOM operation or release has a durable FAILED veto')
        require(item.release not in self.retired, 'HOM release is permanently retired')
        selected = {(artifact, digest) for signal in self.retired.values()
                    for artifact, digests in signal['manifests'].items() for digest in digests}
        require(not any((artifact, digest) in selected for artifact, digests in item.manifests.items()
                        for digest in digests), 'HOM closure intersects a permanently retired manifest')
        require(item.op not in self.recovering and self.reserved.get(item.op, item) == item,
                'HOM operation ID already bound to different content')
        require(all(same.release != item.release or same == item for same in self.reserved.values()),
                'HOM release already bound to a different operation')

    def reserve(self, item):
        self.admission(item)
        require(item.op not in self.reserved, 'duplicate HOM operation reservation')
        self.reserved[item.op] = item

    def complete(self, op, records):
        require(op in self.reserved and op not in self.completed, 'unknown or duplicate HOM completion')
        item = self.reserved[op]
        self._validate_records(records)
        self.completed[op] = records
        self._activate(item)

    def _validate_records(self, records):
        require(records and all(key.startswith(EXPIRE_PREFIXES)
                                and isinstance(binding, list) and len(binding) == 2
                                and isinstance(binding[0], str) and binding[0] not in ('', 'null')
                                and isinstance(binding[1], str) and _HASH.fullmatch(binding[1])
                                for key, binding in records.items()), 'unbound HOM historical records')
        require(not any(key in prior for prior in self.completed.values() for key in records),
                'HOM historical record key shared between releases')

    def _activate(self, item):
        for artifact in item.indexes:
            order = self.windows.setdefault(artifact, [])
            self.windows[artifact] = [item.op, *(op for op in order if op != item.op)][:RETAINED]

    def target(self, op):
        require(op in self.completed, 'HOM recovery requires a proven promotion')
        item = self.reserved[op]
        require(item.release not in self.failed, 'HOM target has a durable FAILED veto')
        require(item.release not in self.retired
                and all(op in self.windows[artifact] for artifact in item.indexes),
                'HOM recovery target is outside the whole-release retention window')
        return item

    def recovery_intent(self, operation, original, **binding):
        require(not self.pending(), 'previous HOM recovery is unresolved')
        self.target(original)
        require(operation not in self.reserved and operation not in self.recovering
                and operation not in self.failed_recoveries and not any(operation in ops for ops in self.failed.values()),
                'HOM recovery operation already bound or release vetoed')
        self.recovering[operation] = original
        self.intents[operation] = binding

    def recovered(self, operation, records):
        require(operation in self.pending() and operation not in self.failed_recoveries,
                'unknown or duplicate HOM recovery completion')
        original = self.recovering[operation]
        self._validate_records(records)
        self.completed[original] = self.completed[original] | records
        self._activate(self.target(original))
        self.recovered_ops.add(operation)

    def checked_stable(self, observed):
        for artifact, val in observed.items():
            window = self.windows.get(artifact, ())
            active = self.reserved[window[0]] if window else None
            expected = (active.release, active.indexes[artifact]) if active else (None, None)
            require(val == expected, 'HOM stable differs from the independently proven retention history')

    def candidates(self):
        require(not self.pending(), 'HOM recovery is unresolved')
        kept = {op for window in self.windows.values() for op in window}
        return tuple(op for op in self.completed
                     if op not in kept and self.reserved[op].release not in self.retired)

    def signal(self, op):
        require(op in self.candidates(), 'HOM retirement requires a complete release outside every window')
        item = self.reserved[op]
        protected = {}
        for incoming in self.reserved.values():
            if incoming.op != op and incoming.release not in self.retired:
                for artifact, members in incoming.manifests.items():
                    protected.setdefault(artifact, set()).update(members)
        # If a former release shares a manifest, it may be selected only when
        # its last living consumer retires. The ECR selector is by exact member.
        return {'operation': op, 'release': item.release, 'days': RECORD_DAYS,
                'records': self.completed[op],
                'manifests': {artifact: sorted(set(members) - protected.get(artifact, set()))
                              for artifact, members in item.manifests.items()}}

    def retire(self, signal):
        require(self.signal(signal['operation']) == signal, 'HOM retirement signal does not match the window')
        self.retired[signal['release']] = signal
        self.retirement_sequences[signal['release']] = self.sequence + 1

    def mature(self, body):
        release = body['release']
        require(set(body) == {'release', 'retirement'} and release in self.retired
                and release not in self.matured and release not in self.failed and not self.pending(),
                'invalid or duplicate HOM record maturity')
        reference = body['retirement']
        key = LEDGER_PREFIX + f'{self.retirement_sequences[release]:016d}.json'
        require(isinstance(reference, list) and len(reference) == 3 and reference[0] == key
                and isinstance(reference[1], str) and reference[1] not in ('', 'null')
                and isinstance(reference[2], str) and _HASH.fullmatch(reference[2]),
                'invalid retirement event version or digest')
        self.matured[release] = reference

    def history_bindings(self, prefix):
        mature = {key: binding for release in self.matured for key, binding in self.retired[release]['records'].items()
                  if key.startswith(prefix)}
        return self.sealed(prefix), mature

    def apply(self, event):
        kind, body = event['kind'], event['body']
        if kind == 'reserve':
            self.reserve(Activation(**body))
        elif kind == 'complete':
            self.complete(body['operation'], body['records'])
        elif kind == 'failed':
            release, op = body['release'], body['operation']
            require(_HASH.fullmatch(release) and op not in self.failed.get(release, ()),
                    'invalid or duplicate HOM FAILED veto')
            self.failed.setdefault(release, set()).add(op)
        elif kind == 'failed_recovery':
            op, release = body['operation'], body['release']
            require(op not in self.failed_recoveries and _HASH.fullmatch(release),
                    'invalid or duplicate failed HOM recovery')
            self.failed_recoveries[op] = release
        elif kind == 'recovery_aborted':
            op = body['operation']
            require(op in self.pending() and self.failed_recoveries.get(op)
                    == self.reserved[self.recovering[op]].release, 'unproven failed HOM recovery')
            self.aborted_ops.add(op)
        elif kind == 'recovery_intent':
            self.recovery_intent(**body)
        elif kind == 'recovered':
            self.recovered(body['operation'], body['records'])
        elif kind == 'retire':
            self.retire(body)
        elif kind == 'records_mature':
            self.mature(body)
        else:
            require(False, 'unknown HOM retention event')
        self.sequence += 1

    def sealed(self, prefix):
        return {key: binding for records in self.completed.values()
                for key, binding in records.items() if key.startswith(prefix)}

    def expiration(self, prefix):
        """Exact, independently read ledger bindings for the receipt adapter."""
        return {key: binding for signal in self.retired.values()
                for key, binding in signal['records'].items() if key.startswith(prefix)}
