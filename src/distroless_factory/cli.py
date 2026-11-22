"""Command line: ``distroless-factory`` and ``python -m distroless_factory``.

The only layer that touches the process (arguments, streams, exit status). It
renders catalog results; every rule, including an empty selection, is decided
by the catalog domain.

The operational commands ``plan``, ``promote`` and ``reconcile`` (CL-09 §7 to §9) build
their ports through the composition root, imported only inside those commands, run the
lifecycle use cases on them and write exactly one JSON report to standard output and a
short summary to standard error. Exit codes are the closed table of CL-09 §8. Besides the
calls of the use cases, the command line makes one port call of its own,
``accepted_producers()``, once and only with ``--release`` (§7.4); the destination checks
are not ports. The command line reads no environment variable.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import re
import sys
import traceback
from types import SimpleNamespace

from datetime import datetime as _datetime
from distroless_factory import __version__
from distroless_factory._build_info import REVISION
from distroless_factory.adapters.destination import gates_passed
from distroless_factory.adapters.receipt_codec import encode_receipt
from distroless_factory.catalog.model import SelectionError
from distroless_factory.lifecycle import approval_policy
from distroless_factory.lifecycle.identity import (
    BuildTag, IdentityError, OperationAction, OperationId, ProducerIdentity, ReleaseId, ReleaseRef,
)
from distroless_factory.lifecycle.model import Approval, Environment, ImageCandidate, Release
from distroless_factory.lifecycle.ports import PortError
from distroless_factory.lifecycle.usecases import (
    Attempt, ExecutorContext, PlanStatus, ReconcileClass, ReconcileMode, UnitOutcome, execute_promotion,
    plan_promotion, reconcile_operation,
)

SCHEMA_VERSION = 1
ACCEPTED, REFUSED = 0, 1  # argparse exits 2 on usage errors

# CL-09 §8.1: the closed table of the operational commands.
DONE, DECLINED, INVALID_INVOCATION, NOT_CONCLUDED, DEFECT = 0, 1, 2, 3, 70
OUTCOMES = {DONE: 'DONE', DECLINED: 'DECLINED', INVALID_INVOCATION: 'INVALID_INVOCATION',
            NOT_CONCLUDED: 'NOT_CONCLUDED', DEFECT: 'DEFECT'}
# The operation report is schema 2 from the CO-07 slice 2 on (CL-09 §9.2, §9.10): schema 1 plus
# the ``verifier`` key. The record writers keep their own report and its schema 1; the two
# constants are separate so that one never moves the other.
REPORT_RECORD, REPORT_SCHEMA_VERSION = 'operation-report', 2
# ``reconcile --receipts`` asks for schema 3 (CL-09 §9.10): schema 2 plus the receipt evidence of each
# reconciled unit. The version follows the argument alone, whatever the outcome of the invocation, and
# without the argument the report is the schema 2 one, byte for byte.
RECEIPTS_SCHEMA_VERSION = 3
WRITER_SCHEMA_VERSION = 1
# The sections the flow fills, each at most once; every key always exists, null when it does
# not apply (§9.2). A section a later contract adds goes here and into its builder only.
# ``verifier`` is rendered from the composition's VerifierCallLog when the document is built
# (§9.8), so a refusal or a defect still reports the calls up to it.
SECTIONS = ('configuration', 'preflight', 'gates', 'plan', 'execution', 'reconciliation', 'error', 'verifier')
_UNCONCLUDED = frozenset({ReconcileClass.PROMOTED_UNVERIFIED, ReconcileClass.PROMOTED_INCOMPLETE,
                          ReconcileClass.INCOMPLETE, ReconcileClass.INDETERMINATE, ReconcileClass.CONFLICT,
                          ReconcileClass.V1_HOLD})
_WINDOW = re.compile(r'[a-z0-9][a-z0-9-]{2,62}')
_ACTIONS = list(OperationAction)


# --- arguments (CL-09 §7.1, §7.2) ---------------------------------------------------------------

def _config(text):
    if not text:
        raise argparse.ArgumentTypeError('must be a non-empty path')
    return text


def _operation_id(text):
    try:
        op_id = OperationId.parse(text)
    except IdentityError as error:
        raise argparse.ArgumentTypeError(str(error)) from None
    if op_id.action is not OperationAction.PROMOTE:
        raise argparse.ArgumentTypeError(f'{text}: only promote operation ids (recovery is deferred, CL-05A §8)')
    return op_id


def _release(text):
    """``r<run>-a<attempt>`` or ``<owner>/<name>@r<run>-a<attempt>``, the form of str(ReleaseRef)."""
    repository, separator, release_id = text.rpartition('@')
    try:
        ReleaseId.parse(release_id)
        if separator:
            ProducerIdentity(repository, 1, 1)   # the repository text rule of the domain
    except IdentityError as error:
        raise argparse.ArgumentTypeError(f'{text}: {error}') from None
    return text


def _window(text):
    if _WINDOW.fullmatch(text) is None:
        raise argparse.ArgumentTypeError(f'{text!r} must match {_WINDOW.pattern}')
    return text


def _digest_arg(text):
    """A sha256 index digest, ``sha256:<64 lowercase hex>``."""
    if re.fullmatch(r'sha256:[0-9a-f]{64}', text) is None:
        raise argparse.ArgumentTypeError(f'{text!r} must be sha256:<64 lowercase hex>')
    return text


def _member_digest_arg(text):
    """``NAME=sha256:<64 lowercase hex>``: the index digest expected of one member, as (name, digest)."""
    name, separator, digest = text.partition('=')
    if not separator or not name:
        raise argparse.ArgumentTypeError(f'{text!r} must be NAME=sha256:<64 lowercase hex>')
    return name, _digest_arg(digest)


def _instant_arg(text):
    """An RFC 3339 instant with an offset (the approval time); a naive value is refused."""
    try:
        moment = _datetime.fromisoformat(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f'{text!r} is not an RFC 3339 date-time: {error}') from None
    if moment.utcoffset() is None:
        raise argparse.ArgumentTypeError(f'{text!r} needs an offset; a local date-time is refused')
    return moment


def version_line():
    """CL-17 §4.2/§4.3: the program name, the version and the revision, from the one build-info
    source. A pinned build shows ``(git <SHA>)``; a development build shows
    ``revision unavailable`` and names no SHA. ``git`` is never run and ``.git`` is never read."""
    suffix = f'(git {REVISION})' if REVISION is not None else 'revision unavailable'
    return f'distroless-factory {__version__} {suffix}'


class _VersionAction(argparse.Action):
    """Print ``version_line()`` verbatim and exit 0.

    argparse's own ``action='version'`` routes the text through HelpFormatter, which wraps it to
    the terminal width: on a runner (``env -i``, no ``COLUMNS``) the single-line identity gains a
    newline before ``(git <SHA>)`` and the byte-exact read-back of CL-17 §3.2.8 (V-b/R-a) fails.
    Writing the line straight to stdout keeps the output one stable line, the same with any COLUMNS,
    with or without a TTY, and under a pipe or a file redirection."""

    def __init__(self, option_strings, dest, **kwargs):
        kwargs.setdefault('nargs', 0)
        kwargs.setdefault('help', 'show the program version and revision, then exit')
        super().__init__(option_strings, dest, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        sys.stdout.write(version_line() + '\n')
        parser.exit(0)


def parser():
    root = argparse.ArgumentParser(prog='distroless-factory', description='Factory Distroless V2.')
    root.add_argument('--version', action=_VersionAction)
    commands = root.add_subparsers(dest='command', required=True, metavar='COMMAND')
    units = commands.add_parser('units', help='release units of the catalog')
    actions = units.add_subparsers(dest='action', required=True, metavar='ACTION')
    listing = actions.add_parser('list', help='list the canonical release units')
    validate = actions.add_parser('validate', help='validate a selection of catalog artifacts')
    validate.add_argument('names', nargs='*', metavar='ARTIFACT')
    for command in (listing, validate):
        command.add_argument('--format', choices=('text', 'json'), default='text')
    operational = {
        'plan': commands.add_parser('plan', help='plan a promotion; reads only'),
        'promote': commands.add_parser('promote', help='plan and execute a promotion in DEV'),
        'reconcile': commands.add_parser('reconcile', help='inspect or repair an operation in DEV'),
    }
    for name, command in operational.items():
        command.add_argument('--config', required=True, type=_config, metavar='PATH')
        command.add_argument('--env', required=True, choices=('DEV', 'HOM') if name == 'plan' else ('DEV',))
        command.add_argument('--op-id', required=True, type=_operation_id, metavar='OP')
        command.add_argument('--window', required=name == 'promote', type=_window, metavar='ID')
        if name != 'reconcile':
            command.add_argument('--release', type=_release, metavar='REF')
            command.add_argument('--resume', action='store_true')
    operational['reconcile'].add_argument('--mode', choices=tuple(mode.value for mode in ReconcileMode),
                                          default=ReconcileMode.INSPECT.value)
    operational['reconcile'].add_argument('--operation', type=_operation_id, metavar='OP')
    operational['reconcile'].add_argument('--receipts', action='store_true')
    root.operational = operational
    # The record writers of the DEV release wrappers (CL-12 recorte DEV): create-once of the
    # Release and of the DEV approval, each read back. They touch only the records bucket, so
    # they compose a records-only path and never need the registry or verifier backends.
    register = commands.add_parser('register-release', help='record a Release create-once in DEV')
    register.add_argument('--config', required=True, type=_config, metavar='PATH')
    register.add_argument('--env', required=True, choices=('DEV',))
    register.add_argument('--record', required=True, type=_config, metavar='PATH',
                          help='JSON with the release fields and the provenance references')
    approve = commands.add_parser('approve', help='record a DEV approval create-once')
    approve.add_argument('--config', required=True, type=_config, metavar='PATH')
    approve.add_argument('--env', required=True, choices=('DEV',))
    approve.add_argument('--release', required=True, type=_release, metavar='REF')
    approve.add_argument('--approver', required=True, metavar='IDENTITY')
    approve.add_argument('--approved-at', required=True, type=_instant_arg, metavar='RFC3339')
    # The Owner's explicit assent binds the exact release AND its member digests: one expected
    # index digest per member of every unit of the release, checked against the registered Release
    # before the approval is written. --go-digest/--go-dev-digest are the aliases of the go1-26
    # unit, valid only for the release whose units are exactly that one.
    approve.add_argument('--member-digest', action='append', type=_member_digest_arg, dest='member_digests',
                         metavar='NAME=SHA256', help='once per member of every unit of the release')
    approve.add_argument('--go-digest', type=_digest_arg, metavar='SHA256',
                         help='alias, go1-26 unit only: the digest of its runtime member')
    approve.add_argument('--go-dev-digest', type=_digest_arg, metavar='SHA256',
                         help='alias, go1-26 unit only: the digest of its -dev member')
    # Approval by policy (D20, D51; CL-12 recorte DEV §3.1 for DEV and §3.2 for HOM): no approver is
    # given. The command reads the plan, runs the verifier on every member and checks the evidence
    # document before it writes. The environment chooses the policy; the rule is the same.
    policy = commands.add_parser('approve-by-policy', help='approve a release by policy, create-once')
    policy.add_argument('--config', required=True, type=_config, metavar='PATH')
    policy.add_argument('--env', required=True, choices=('DEV', 'HOM'))
    policy.add_argument('--op-id', required=True, type=_operation_id, metavar='ID',
                        help='op-promote-r<run>-a<attempt> of this run, for the plan and the verifier log')
    policy.add_argument('--release', required=True, type=_release, metavar='REF')
    policy.add_argument('--approved-at', required=True, type=_instant_arg, metavar='RFC3339')
    policy.add_argument('--evidence', required=True, type=_config, metavar='PATH',
                        help='the approval evidence document (coverage and consumer smoke; in HOM, also the '
                             'proof of the DEV promotion)')
    policy.add_argument('--before-verifier', action='store_true',
                        help='stop before the verifier: judge the plan, the gates of the destination and the '
                             'evidence, report the digests of the release and write nothing')
    root.writers = {'register-release': register, 'approve': approve, 'approve-by-policy': policy}
    return root


def _combinations(args, operational):
    """The rules between arguments (§7.2): parser.error, exit 2, before any composition."""
    command = operational[args.command]
    if getattr(args, 'resume', False) and args.release is None:
        command.error('--resume needs --release (LC-41)')
    if args.command == 'reconcile':
        if args.mode == ReconcileMode.REPAIR.value and args.window is None:
            command.error('--window is required with --mode repair')
        if args.operation is not None and args.operation == args.op_id:
            command.error('--operation must differ from --op-id')


# The unit of the two aliases of approve, kept for the go1-26 chain: --go-digest stands for the
# --member-digest of its runtime member and --go-dev-digest for the one of its -dev member, and
# they are valid only when the registered unit is this one.
_GO_UNIT = 'go1-26'


def _approval_forms(args, command):
    """The two forms of ``approve``, exactly one per invocation: ``--member-digest`` once per
    member, with no name repeated, or the two go1-26 aliases together. parser.error, exit 2,
    before any composition. Leaves in ``args.go_aliases`` which form was given.
    """
    aliases = [value for value in (args.go_digest, args.go_dev_digest) if value is not None]
    if args.member_digests is None:
        if not aliases:
            command.error('one --member-digest NAME=SHA256 per member of the unit is required')
        if len(aliases) != 2:
            command.error('--go-digest and --go-dev-digest are given together or not at all')
        args.go_aliases = True
        return
    if aliases:
        command.error('--member-digest is not combined with --go-digest or --go-dev-digest')
    names = [name for name, _ in args.member_digests]
    repeated = sorted({name for name in names if names.count(name) > 1})
    if repeated:
        command.error(f'--member-digest names {", ".join(repeated)} more than once')
    args.go_aliases = False


# --- units (unchanged) --------------------------------------------------------------------------

def unit_document(unit):
    return {'unit_id': unit.unit_id, 'runtime': unit.runtime, 'dev': unit.dev,
            'members': list(unit.members)}


def write_json(document):
    print(json.dumps({'schema_version': SCHEMA_VERSION, **document}, indent=2))


def write_units(units):
    width = max(len(unit.unit_id) for unit in units)
    for unit in units:
        print(f'{unit.unit_id:<{width}}  {" ".join(unit.members)}')


def list_units(catalog, output):
    units = catalog.canonical_units()
    if output == 'json':
        write_json({'units': [unit_document(unit) for unit in units]})
    else:
        write_units(units)
        print(f'{len(units)} units, {sum(len(unit.members) for unit in units)} artifacts')
    return ACCEPTED


def validate_units(catalog, names, output):
    try:
        selection = catalog.validate_selection(list(names))
    except SelectionError as refused:
        if output == 'json':
            write_json({'valid': False, 'issues': [
                {'code': str(issue.code), 'subject': issue.subject, 'detail': issue.detail}
                for issue in refused.issues]})
        else:
            print(f'refused: {len(refused.issues)} issue(s)', file=sys.stderr)
            for issue in refused.issues:
                print(f'{issue.code}: {issue.detail}', file=sys.stderr)
        return REFUSED
    if output == 'json':
        write_json({'valid': True, 'units': [unit_document(unit) for unit in selection.units],
                    'artifacts': list(selection.artifacts)})
    else:
        print(f'accepted: {len(selection.units)} units, {len(selection.artifacts)} artifacts')
        write_units(selection.units)
    return ACCEPTED


# --- report serialization (CL-09 §9.4, §9.5) ----------------------------------------------------

def _value(item):
    return None if item is None else item.value


def _instant(moment):
    return None if moment is None else moment.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _ref(ref):
    if ref is None:
        return None
    producer = ref.producer
    return {'producer': {'owner_id': producer.owner_id, 'repository': producer.repository,
                         'repository_id': producer.repository_id},
            'release_id': str(ref.release_id)}


def _text(item):
    return None if item is None else str(item)


def _image(image):
    return {'artifact': image.artifact, 'build_tag': str(image.build_tag), 'digest': image.digest}


def _release_record(release):
    if release is None:
        return None
    return {'images': [_image(image) for image in release.images], 'ref': _ref(release.ref),
            'source_sha': release.source_sha, 'units': [str(unit) for unit in release.units]}


def _operation(operation):
    if operation is None:
        return None
    return {'environment': operation.environment.value, 'op_id': str(operation.op_id), 'reason': operation.reason,
            'release': _ref(operation.release), 'units': [str(unit) for unit in operation.units]}


def _decision(decision):
    return {'environment': decision.environment.value, 'ready_at': _instant(decision.ready_at),
            'reasons': [reason.value for reason in decision.reasons], 'release': _ref(decision.release),
            'status': decision.status.value}


def _state(state):
    hold = state.hold
    return {'artifact': state.artifact, 'current': _ref(state.current), 'digest': state.digest,
            'environment': state.environment.value,
            'hold': None if hold is None else {'cause': hold.cause.value, 'detail': hold.detail,
                                               'operation': _text(hold.operation), 'pending': _ref(hold.pending)},
            'watermark': None if state.watermark is None else _ref(state.watermark.release)}


def _stable(observation):
    return {'artifact': observation.artifact, 'digest': observation.digest,
            'environment': observation.environment.value}


def _observation(observation):
    return {'environment': observation.environment.value, 'stable': [_stable(item) for item in observation.stable],
            'states': [_state(item) for item in observation.states], 'unit': str(observation.unit)}


def _receipt(receipt):
    if receipt is None:
        return None
    return {'completed_at': _instant(receipt.completed_at), 'detail': receipt.detail,
            'digests': [[artifact, digest] for artifact, digest in receipt.digests],
            'environment': receipt.environment.value, 'failed_phase': _value(receipt.failed_phase),
            'op_id': str(receipt.op_id), 'record_sha256': hashlib.sha256(encode_receipt(receipt)).hexdigest(),
            'release': _ref(receipt.release), 'status': receipt.status.value, 'unit': str(receipt.unit)}


def _decision_order(decision):
    producer, build = decision.release.producer, decision.release.release_id.build
    return producer.repository, producer.repository_id, producer.owner_id, build.run, build.attempt


def _history_order(receipt):
    op_id = receipt.op_id
    return receipt.unit.position, _ACTIONS.index(op_id.action), op_id.run.run, op_id.run.attempt


def _plan(plan):
    if plan is None:
        return None
    return {'decisions': [_decision(item) for item in sorted(plan.decisions, key=_decision_order)],
            'environment': plan.environment.value,
            'history': [_receipt(item) for item in sorted(plan.history, key=_history_order)],
            'now': _instant(plan.now), 'observations': [_observation(item) for item in plan.observations],
            'op_id': str(plan.op_id), 'operation': _operation(plan.operation), 'release': _release_record(plan.release),
            'requested': _ref(plan.requested), 'resume': plan.resume, 'status': plan.status.value,
            'units': [{'decision': _decision(decision), 'unit': str(unit)} for unit, decision in plan.units]}


def _execution(report):
    return {'aggregate_ready': report.aggregate_ready, 'attempt': report.attempt.value, 'cause': _value(report.cause),
            'detail': report.detail, 'promoted': [str(unit) for unit in report.promoted],
            'replan': _plan(report.replan),
            'units': [{'confirmed': list(item.confirmed), 'effects': item.effects.value,
                       'holds': [_state(state) for state in item.holds], 'outcome': item.outcome.value,
                       'phase': _value(item.phase), 'reasons': list(item.reasons), 'receipt': _receipt(item.receipt),
                       'unit': str(item.unit), 'unknown': list(item.unknown)} for item in report.units]}


def _receipt_evidence(evidence):
    """Schema 3: what the reconciliation established about the receipt of one unit. The record, with the
    ``record_sha256`` of the receipt the port returned, exists only when the state is READ; the block is
    null in the group without an operation, where there is no receipt key to read."""
    if evidence is None:
        return None
    return {'detail': evidence.detail, 'record': _receipt(evidence.receipt), 'state': evidence.state.value}


def _reconciliation(mode, operation, operations, receipts=False):
    """The block of §9.5. Only with ``receipts`` (schema 3) each unit also carries ``receipt``."""
    return {'mode': mode.value, 'operation': _text(operation), 'operations': [
        {'op_id': _text(item.op_id), 'release': _ref(item.release), 'units': [
            {'classification': unit.classification.value, 'detail': unit.detail, 'evidence': _value(unit.evidence),
             'repaired': list(unit.repaired), 'unconfirmed': list(unit.unconfirmed), 'unit': str(unit.unit),
             **({'receipt': _receipt_evidence(unit.receipt)} if receipts else {})}
            for unit in item.units]} for item in operations]}


def _configuration(configuration):
    records = configuration.records
    return {'account': configuration.account, 'authorized_window': configuration.authorized_window,
            'clock': configuration.clock, 'environment': configuration.environment.value,
            'fixed_now': _instant(configuration.fixed_now), 'policies_dir': configuration.policies_dir,
            'profile': configuration.profile,
            'records': {'base_prefix': records.base_prefix, 'bucket': records.bucket,
                        'policy_deny_sids': list(records.policy_deny_sids)},
            'region': configuration.region,
            'registry': {'repository_prefix': configuration.registry.repository_prefix},
            'role_arn': configuration.role_arn}


def _preflight(preflight):
    observed = preflight.observed
    return {'detail': preflight.detail,
            'expected': {'account': preflight.expected_account, 'role_arn': preflight.expected_role_arn},
            'observed': None if observed is None else {'account': observed.account, 'arn': observed.arn,
                                                       'user_id': observed.user_id},
            'result': preflight.result.value}


def _gates(checks, passed):
    return {'checks': [{'check': item.check, 'detail': item.detail, 'permission': item.permission,
                        'result': item.result.value} for item in checks], 'passed': passed}


# --- exit codes (CL-09 §8) ----------------------------------------------------------------------

def _plan_code(status, passed=None):
    if status is PlanStatus.EXECUTABLE:
        return DONE if passed is True else DECLINED if passed is False else NOT_CONCLUDED
    return DONE if status is PlanStatus.NOTHING_TO_DO else DECLINED


def promotion_code(report):
    """§8.3, total and without overlap; an incoherent report is a defect."""
    if report.attempt is Attempt.CONCLUDED and report.cause is None:
        outcomes = [item.outcome for item in report.units]
        if any(outcome in (UnitOutcome.UNRESOLVED, UnitOutcome.NOT_STARTED) for outcome in outcomes):
            return NOT_CONCLUDED
        return DONE if all(outcome is UnitOutcome.PROMOTED for outcome in outcomes) else DECLINED
    if report.attempt is Attempt.ENDED and report.cause is not None:
        return NOT_CONCLUDED
    raise RuntimeError(f'incoherent execution report: attempt {report.attempt} with cause {report.cause}')


def reconciliation_code(mode, operations):
    """§8.4, its rules in order, over every unit of every operation returned."""
    units = [unit for operation in operations for unit in operation.units]
    if any(unit.classification in _UNCONCLUDED for unit in units):
        return NOT_CONCLUDED
    if mode is ReconcileMode.REPAIR and any(unit.repaired or unit.unconfirmed for unit in units):
        return NOT_CONCLUDED
    if any(unit.classification is ReconcileClass.FAILED for unit in units):
        return DECLINED
    return DONE


# --- the operational flow (CL-09 §7.3, §7.4) ----------------------------------------------------

class _Stop(Exception):
    """A refusal decided by the command line itself: exit code, error kind and detail."""

    def __init__(self, code, kind, detail, error=None):
        super().__init__(detail)
        self.code, self.kind, self.detail, self.error = code, kind, detail, error


class _Run:
    """One operational invocation: what it has learned so far, for the report."""

    def __init__(self, args, started_at):
        self.args, self.started_at = args, started_at
        self.sections = dict.fromkeys(SECTIONS)
        self.config_sha256, self.policies, self.caller_arn, self.operator = None, [], None, None
        self.finished_at = None
        self.code = None
        self.verifier_log = None     # the VerifierCallLog of a promote, once composed (§9.8)

    def error(self, kind, error=None, detail=None):
        self.sections['error'] = {'kind': kind, 'type': None if error is None else type(error).__name__,
                                  'detail': str(error) if detail is None else detail}

    def preflight(self, preflight):
        self.sections['preflight'] = _preflight(preflight)
        if preflight.observed is not None:
            self.caller_arn, self.operator = preflight.observed.arn, preflight.operator

    def composed(self, composition):
        self.config_sha256 = composition.config_sha256
        self.sections['configuration'] = _configuration(composition.configuration)
        self.preflight(composition.preflight)
        self.policies = [{'path': item.path, 'sha256': item.sha256} for item in composition.policies]

    def refused(self, error, preflight_refused):
        """Exit 2 with a report: what the refusal carries fills what is still empty."""
        if isinstance(error, preflight_refused):
            self.preflight(error.preflight)
            self.policies = self.policies or [{'path': item.path, 'sha256': item.sha256} for item in error.policies]
            kind = 'PREFLIGHT'
        else:
            kind = 'CONFIGURATION'
        if self.config_sha256 is None:
            self.config_sha256 = error.config_sha256
        if self.sections['configuration'] is None and error.configuration is not None:
            self.sections['configuration'] = _configuration(error.configuration)
        self.error(kind, error)
        return INVALID_INVOCATION

    def gates(self, composition):
        checks = composition.destination()
        passed = gates_passed(checks)
        self.sections['gates'] = _gates(checks, passed)
        return passed

    def resolve(self, ports, text):
        """§7.3: one accepted_producers() call; exactly one producer gives the ReleaseRef."""
        producers = ports.policies.accepted_producers()
        repository, separator, release_id = text.rpartition('@')
        candidates = [item for item in producers if not separator or item.repository == repository]
        if len(candidates) != 1:
            raise _Stop(INVALID_INVOCATION, 'RELEASE', f'--release {text}: {len(candidates)} accepted producer(s) '
                        f'match, exactly one is needed')
        return ReleaseRef(candidates[0], ReleaseId.parse(release_id))

    def execute(self, invocation, compose, command):
        composition = compose(invocation)
        self.composed(composition)
        if invocation.command is command.PROMOTE:
            # §9.8: in promote, with the composition created, ``verifier`` is an object; plan and
            # reconcile never call verify, and their ``verifier`` stays null.
            self.verifier_log = composition.verifier_log
        ports = composition.ports
        if invocation.command is command.RECONCILE:
            return self.reconcile(invocation, composition)
        requested = None if invocation.release is None else self.resolve(ports, invocation.release)
        try:
            plan = plan_promotion(ports, invocation.environment, invocation.op_id, requested=requested,
                                  resume=invocation.resume)
        except (PortError, ValueError) as error:
            raise _Stop(NOT_CONCLUDED, 'PLAN', str(error), error) from error
        self.sections['plan'] = _plan(plan)
        if plan.status is not PlanStatus.EXECUTABLE:
            return _plan_code(plan.status)
        passed = self.gates(composition)
        if invocation.command is command.PLAN:
            return _plan_code(plan.status, passed)
        # §9.9, item 4: the decorator gets the very plan object the report shows and the use case executes.
        composition.verifier_log.deliver_plan(plan)
        report = execute_promotion(ports, plan, ExecutorContext(invocation.environment, invocation.op_id, passed))
        self.sections['execution'] = _execution(report)
        return promotion_code(report)

    def reconcile(self, invocation, composition):
        context = None
        if invocation.mode is ReconcileMode.REPAIR:
            passed = self.gates(composition)
            if passed is not True:
                raise _Stop(DECLINED if passed is False else NOT_CONCLUDED, 'GATES',
                            f'the destination gates gave {json.dumps(passed)}; the repair needs true and does not run')
            context = ExecutorContext(invocation.environment, invocation.op_id, True)
        try:
            operations = reconcile_operation(composition.ports, invocation.environment, op_id=invocation.operation,
                                             mode=invocation.mode, context=context)
        except ValueError as error:
            raise _Stop(NOT_CONCLUDED, 'RECONCILE', str(error), error) from error
        self.sections['reconciliation'] = _reconciliation(invocation.mode, invocation.operation, operations,
                                                          receipts=getattr(self.args, 'receipts', False))
        return reconciliation_code(invocation.mode, operations)

    def document(self, minimal=False):
        args = self.args
        sections = dict.fromkeys(SECTIONS) if minimal else self.sections
        if minimal:
            sections['error'] = self.sections['error']
        elif self.verifier_log is not None:
            sections = {**sections, 'verifier': self.verifier_log.report()}
        version = RECEIPTS_SCHEMA_VERSION if getattr(args, 'receipts', False) else REPORT_SCHEMA_VERSION
        return {
            'record': REPORT_RECORD, 'schema_version': version, 'command': args.command,
            'environment': args.env, 'op_id': str(args.op_id), 'window': args.window,
            'exit_code': self.code, 'outcome': OUTCOMES[self.code],
            'provenance': {
                'arguments': {'command': args.command, 'config': args.config, 'environment': args.env,
                              'mode': getattr(args, 'mode', None), 'op_id': str(args.op_id),
                              'operation': _text(getattr(args, 'operation', None)),
                              'release': getattr(args, 'release', None), 'resume': getattr(args, 'resume', False),
                              'window': args.window},
                'caller_arn': None if minimal else self.caller_arn,
                'config_sha256': None if minimal else self.config_sha256,
                'executor': {'package': 'distroless-factory', 'revision': REVISION, 'version': __version__},
                'finished_at': _instant(self.finished_at), 'operator': None if minimal else self.operator,
                'policies': [] if minimal else self.policies, 'started_at': _instant(self.started_at)},
            **sections,
        }

    def summary(self):
        args = self.args
        lines = [f'{args.command} {args.env} {args.op_id}: {OUTCOMES[self.code]} (exit {self.code})']
        execution, plan, reconciliation, error = (self.sections[name] for name in
                                                  ('execution', 'plan', 'reconciliation', 'error'))
        if execution is not None:
            outcomes = {}
            for unit in execution['units']:
                outcomes.setdefault(unit['outcome'].lower(), []).append(unit['unit'])
            lines.append(f'attempt {execution["attempt"]}: '
                         + '; '.join(f'{outcome} {", ".join(units)}' for outcome, units in outcomes.items()))
        elif plan is not None:
            lines.append(f'plan {plan["status"]}')
        if reconciliation is not None:
            classes = [unit['classification'] for item in reconciliation['operations'] for unit in item['units']]
            lines.append(f'reconcile {reconciliation["mode"]}: {len(reconciliation["operations"])} operation(s), '
                         + (', '.join(sorted(set(classes))) or 'nothing found'))
        if error is not None:
            lines.append(f'error {error["kind"]}: {error["detail"]}')
        return '\n'.join(lines) + '\n'


def _render(run):
    """Exactly one JSON document; a report that cannot be serialized is a defect (§9.1)."""
    for minimal in (False, True):
        try:
            return json.dumps(run.document(minimal), sort_keys=True, indent=2, ensure_ascii=True,
                              allow_nan=False) + '\n'
        except Exception as error:   # noqa: BLE001 -- any failure to serialize is a defect (§9.1)
            traceback.print_exception(error, file=sys.stderr)
            run.code = DEFECT
            run.error('DEFECT', error)
    return ''


def _wall_clock():
    return datetime.now(timezone.utc)


def operate(args, *, compose=None, wall_clock=None):
    """One operational command; returns its exit code (§8)."""
    from distroless_factory import composition
    compose = composition.compose if compose is None else compose
    wall_clock = _wall_clock if wall_clock is None else wall_clock
    run = _Run(args, wall_clock())
    command = composition.Command(args.command)
    invocation = composition.Invocation(
        command, args.config, Environment(args.env), args.op_id, release=getattr(args, 'release', None),
        resume=getattr(args, 'resume', False),
        mode=ReconcileMode(args.mode) if command is composition.Command.RECONCILE else None,
        operation=getattr(args, 'operation', None), window=args.window)
    try:
        run.code = run.execute(invocation, compose, composition.Command)
    except (composition.ConfigurationError, composition.PreflightRefused) as error:
        run.code = run.refused(error, composition.PreflightRefused)
    except _Stop as stop:
        run.code = stop.code
        run.error(stop.kind, stop.error, stop.detail)
    except Exception as error:   # noqa: BLE001 -- §8.5: any other exception is a defect, exit 70
        traceback.print_exception(error, file=sys.stderr)
        run.code = DEFECT
        run.error('DEFECT', error)
    run.finished_at = wall_clock()
    rendered = _render(run)
    sys.stdout.write(rendered)
    try:
        summary = run.summary()
    except Exception:   # noqa: BLE001 -- the summary is no contract (§9.1) and never changes the exit code
        summary = f'{args.command} {args.env} {args.op_id}: {OUTCOMES[run.code]} (exit {run.code})\n'
    sys.stderr.write(summary)
    return run.code


# --- record writers of the DEV release wrappers (CL-12 recorte DEV) -----------------------------

WRITER_RECORD = 'release-record-report'


def _records_only(config_path, environment):
    """Build the records adapter for the writers through the composition root (CL-09): the CLI
    reaches AWS only through ``compose``, never the drivers (architecture boundary D-A10). The
    record writers use only the ``releases`` port and the accepted producers; the full
    composition is reused so the preflight MATCH binds the write to the environment (lesson 8).

    Returns (S3ReleaseRecords, config_sha256, caller_arn, accepted_producers). A refusal of the
    composition (configuration, preflight) propagates as its own ConfigurationError /
    PreflightRefused, which the writer flow turns into the right exit code.

    LIMIT: ``compose`` assembles the ports only once every backend (releases, registry,
    verifier) has one; the registry and verifier defaults are the pending final gate wiring, so
    until they land the real composition refuses here and the writers run only under an injected
    ``make_records`` (as the tests do). This is the only part of the wrappers that waits on that
    integration; the create-once logic and the workflows do not.
    """
    from distroless_factory import composition
    invocation = composition.Invocation(composition.Command.PLAN, config_path, environment,
                                         OperationId.parse('op-promote-r1-a1'))
    result = composition.compose(invocation)
    adapter = result.ports.releases
    producers = result.ports.policies.accepted_producers()
    caller = result.preflight.observed.arn if result.preflight.observed is not None else None
    return adapter, result.config_sha256, caller, tuple(producers)


def _release_from_record(text, environment):
    """Build the Release and its provenance from the writer's --record JSON (strict).

    The JSON names the producer ids, the release id, the source commit, each member's digest,
    the build tag stamp, and the provenance references (source run/attempt and the build, scan
    and signature pointers). No field is inferred; a missing one refuses. The units are never
    listed in it: they are the ones the catalog of this binary gives the members.

    The signature pointer has one form per number of units (CL-12 recorte DEV §4.2 and §4.3):
    ``provenance.signature`` for a release of one unit, and ``provenance.signatures``, an object
    with one entry per unit (a reference or null), for a release of two or more. The other form,
    or the two together, is refused here, before anything is written; what the entries hold is
    checked by the record codec, also before the storage is touched.
    """
    try:
        value = json.loads(text)
    except ValueError as error:
        raise _Stop(INVALID_INVOCATION, 'RELEASE', f'--record is not JSON: {error}', error) from error
    if not isinstance(value, dict):
        raise _Stop(INVALID_INVOCATION, 'RELEASE', '--record must be a JSON object')
    try:
        producer = value['producer']
        ref = ReleaseRef(ProducerIdentity(producer['repository'], producer['repository_id'], producer['owner_id']),
                         ReleaseId.parse(value['release_id']))
        stamp = value['build_tag_stamp']
        images = tuple(ImageCandidate(member['artifact'], member['digest'],
                                      BuildTag(stamp, ref.release_id)) for member in value['members'])
        release = Release(ref, value['source_sha'], images)
        given = value['provenance']
        if not isinstance(given, dict):
            raise TypeError('provenance must be a JSON object')
        form = _signature_form(given, [str(unit) for unit in release.units])
        provenance = {key: given[key] for key in
                      ('source_run', 'source_attempt', 'build_evidence', 'scan_evidence', form)}
    except (KeyError, TypeError, ValueError, IdentityError) as error:
        raise _Stop(INVALID_INVOCATION, 'RELEASE', f'--record is not a valid release: {error}', error) from error
    return release, provenance


def _signature_form(provenance, units):
    """The signature field the --record must carry for these units: ``signature`` for one unit,
    ``signatures`` for two or more. The two together, or the form of the other case, stop the
    writer with exit 2: a record is never converted from one form to the other."""
    single, plural = 'signature' in provenance, 'signatures' in provenance
    if single and plural:
        raise _Stop(INVALID_INVOCATION, 'RELEASE', '--record carries both provenance.signature and '
                    'provenance.signatures: a release of one unit has the first, a release of two or '
                    'more units has the second')
    if len(units) == 1:
        if plural:
            raise _Stop(INVALID_INVOCATION, 'RELEASE', f'--record: the release has the one unit {units[0]}, '
                        'and its provenance carries signature, not signatures')
        return 'signature'
    if not plural:
        raise _Stop(INVALID_INVOCATION, 'RELEASE', f'--record: the release has the units {units}, and its '
                    'provenance carries signatures, one entry per unit, not signature')
    return 'signatures'


def _writer_report(command, environment, outcome, caller, config_sha256,
                   started_at, finished_at, code, detail, readback):
    """One JSON report for a record writer: what it wrote and what the read-back confirmed."""
    return {
        'record': WRITER_RECORD, 'schema_version': WRITER_SCHEMA_VERSION, 'command': command,
        'environment': environment.value, 'exit_code': code, 'outcome': OUTCOMES[code],
        'write': {'outcome': None if outcome is None else outcome.value, 'detail': detail,
                  'read_back': readback},
        'provenance': {'caller_arn': caller, 'config_sha256': config_sha256,
                       'executor': {'package': 'distroless-factory', 'revision': REVISION, 'version': __version__},
                       'started_at': _instant(started_at), 'finished_at': _instant(finished_at)},
    }


def _run_writer(args, make_records, wall_clock):
    """ExecutePromotion-style skeleton for the two writers: compose records-only, write
    create-once, read back, and emit one JSON report. Returns the exit code."""
    started_at = wall_clock()
    environment = Environment(args.env)
    code, detail, readback, outcome = DONE, '', None, None
    caller, config_sha256 = None, None
    from distroless_factory import composition
    try:
        try:
            adapter, config_sha256, caller, producers = make_records(args.config, environment)
        except composition.PreflightRefused as error:
            raise _Stop(INVALID_INVOCATION, 'PREFLIGHT', str(error), error) from error
        except composition.ConfigurationError as error:
            raise _Stop(INVALID_INVOCATION, 'CONFIGURATION', error.detail, error) from error
        if args.command == 'register-release':
            with open(args.record, encoding='utf-8') as handle:
                release, provenance = _release_from_record(handle.read(), environment)
            outcome = adapter.create_release(release, provenance)
            record = adapter.release_record(release.ref)
            if record is None or record.release != release or record.provenance != provenance:
                raise _Stop(NOT_CONCLUDED, 'READ_BACK', 'the read-back does not match the registered release')
            # Every unit of the release is reported. A release of one unit keeps the ``unit`` key
            # its report always had; a release of two or more has ``units``, in catalog order.
            units = [str(unit) for unit in release.units]
            readback = {'release_id': str(release.ref.release_id),
                        'digests': {image.artifact: image.digest for image in release.images},
                        **({'unit': units[0]} if len(units) == 1 else {'units': units})}
            detail = f'release {release.ref.release_id} registered ({outcome.value}) and read back'
        else:  # approve
            ref = _release_ref(args.release, producers)
            # Re-read the Release by this identifier and refuse, before any write, unless it is made
            # of units of the catalog and the digests given are the ones of every member of every
            # unit (CL-12 recorte DEV §4.4): the approval binds the exact release, whose id comes
            # from the registered record, never invented. The approval is of the release, not of a
            # unit: there is no partial approval.
            registered = adapter.release_record(ref)
            if registered is None:
                raise _Stop(INVALID_INVOCATION, 'RELEASE',
                            f'--release {args.release}: no Release is registered for this identifier')
            try:
                units = [str(unit) for unit in registered.release.units]
            except SelectionError as refused:
                raise _Stop(INVALID_INVOCATION, 'RELEASE', f'--release {args.release}: the registered '
                            f'release is not made of catalog units: {refused}', refused) from refused
            if args.go_aliases and units != [_GO_UNIT]:
                raise _Stop(INVALID_INVOCATION, 'RELEASE',
                            f'--release {args.release}: the registered unit is {units}, not the {_GO_UNIT} unit')
            if not units:
                raise _Stop(INVALID_INVOCATION, 'RELEASE',
                            f'--release {args.release}: the registered release has no unit')
            # The members expected are the ones the catalog of this binary gives each unit, never a
            # list written here; the registered Release must have exactly them, in that order.
            from distroless_factory.catalog import units as catalog
            catalog_units = {unit.unit_id: unit for unit in catalog.canonical_units()}
            absent = [name for name in units if name not in catalog_units]
            if absent:
                raise _Stop(INVALID_INVOCATION, 'RELEASE', f'--release {args.release}: the registered '
                            f'unit {", ".join(absent)} is not in the catalog')
            known = [catalog_units[name] for name in units]
            expected = tuple(member for unit in known for member in unit.members)
            members = {image.artifact: image.digest for image in registered.release.images}
            if tuple(members) != expected:
                raise _Stop(INVALID_INVOCATION, 'RELEASE', f'--release {args.release}: the members are '
                            f'{list(members)}, not {" and ".join(expected)}')
            # The Owner's explicit assent binds the exact members and their digests: one digest
            # given per member of every unit, none missing and no other name, each equal to the
            # registered one. The aliases name no member: they are the runtime and the -dev of the
            # go1-26 unit, and are refused above for any release that is not exactly that unit.
            given = ({known[0].runtime: args.go_digest, known[0].dev: args.go_dev_digest} if args.go_aliases
                     else dict(args.member_digests))
            missing = [name for name in expected if name not in given]
            unknown = [name for name in given if name not in expected]
            if missing or unknown:
                subject = (f'the unit {units[0]} has' if len(units) == 1
                           else f'the units {", ".join(units)} have')
                raise _Stop(INVALID_INVOCATION, 'RELEASE',
                            f'--release {args.release}: {subject} the members '
                            f'{" and ".join(expected)}; digest missing for {missing}, not a member: {unknown}')
            diverged = [name for name in expected if members[name] != given[name]]
            if diverged:
                raise _Stop(INVALID_INVOCATION, 'RELEASE',
                            f'--release {args.release}: the registered digest of {", ".join(diverged)} '
                            'differs from the one given')
            from distroless_factory.adapters.release_codec import encode_release
            release_sha256 = hashlib.sha256(
                encode_release(registered.release, registered.provenance)).hexdigest()
            approval = Approval(ref, environment, args.approved_at)
            outcome = adapter.create_approval(approval, args.approver)
            record = adapter.approval_record(ref, environment)
            if record is None or record.approval != approval or record.approver != args.approver:
                raise _Stop(NOT_CONCLUDED, 'READ_BACK', 'the read-back does not match the registered approval')
            # Binding evidence in the report (CL-12 schema unchanged): the release, the digest of
            # every member, the SHA-256 of the re-read Release bytes, and the approver (login:actor_id).
            readback = {'release_id': str(ref.release_id), 'approver': record.approver,
                        'approved_at': _instant(approval.approved_at), 'digests': members,
                        'release_sha256': release_sha256}
            detail = f'approval of {ref.release_id} by {args.approver} registered ({outcome.value}) and read back'
    except _Stop as stop:
        code, detail = stop.code, f'{stop.kind}: {stop.detail}'
    except (PortError, OSError, ValueError) as error:
        code, detail = NOT_CONCLUDED, f'{type(error).__name__}: {error}'
    except Exception as error:   # noqa: BLE001 -- any other failure is a defect, exit 70
        traceback.print_exception(error, file=sys.stderr)
        code, detail = DEFECT, f'DEFECT: {error}'
    finished_at = wall_clock()
    report = _writer_report(args.command, environment, outcome, caller, config_sha256,
                            started_at, finished_at, code, detail, readback)
    try:
        sys.stdout.write(json.dumps(report, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + '\n')
    except Exception as error:   # noqa: BLE001
        traceback.print_exception(error, file=sys.stderr)
        code = DEFECT
    sys.stderr.write(f'{args.command} {args.env}: {OUTCOMES[code]} (exit {code}): {detail}\n')
    return code


# --- approval by policy (D20, D51; CL-12 recorte DEV §3.1 and §3.2) ------------------------------

POLICY_REPORT_RECORD, POLICY_REPORT_SCHEMA_VERSION = 'approval-policy-report', 1
EVIDENCE_RECORD, EVIDENCE_SCHEMA_VERSION = 'approval-evidence', 1
# A policy that asks for the DEV promotion (HOM; CL-12 recorte DEV §3.2) reads schema 2 of the
# evidence, which is schema 1 plus the section ``dev_promotion``, and writes schema 2 of the report,
# which is schema 1 plus ``origin`` (what was read in DEV, and as whom), that section under
# ``evidence`` and ``dev_policies`` under ``policy``. A new key asks for a new version (CL-09 §9.10),
# and each policy takes exactly one: the document and the report of DEV stay the schema 1 ones,
# byte for byte.
EVIDENCE_PROMOTION_SCHEMA_VERSION, POLICY_REPORT_PROMOTION_SCHEMA_VERSION = 2, 2
MAX_EVIDENCE_BYTES = 262_144
APPROVED, ALREADY_APPROVED, POLICY_REFUSED, READY = 'APPROVED', 'ALREADY_APPROVED', 'REFUSED', 'READY_FOR_VERIFIER'
_PINNED_REVISION = re.compile(r'[0-9a-f]{40}')
_EVIDENCE_KEYS = {'record', 'schema_version', 'release', 'source_sha', 'source_run', 'source_attempt',
                  'coverage', 'smoke', 'sources'}
_COVERAGE_KEYS = {'unit', 'required', 'gate', 'result', 'members'}
_SMOKE_KEYS = {'unit', 'release', 'result', 'platforms', 'digests', 'run', 'attempt'}
_PROMOTION_SECTION = 'dev_promotion'
_PROMOTION_KEYS = {'environment', 'release', 'source_sha', 'operation', 'approval_binds_release', 'reading', 'units'}
_READING_KEYS = {'run', 'attempt', 'conclusion', 'exit_code', 'complete', 'coherent'}
_PROMOTION_UNIT_KEYS = {'unit', 'outcome', 'effects', 'members'}
_PROMOTION_MEMBER_KEYS = {'candidate', 'stable', 'hold'}
_RUN_NUMBER = re.compile(r'[1-9][0-9]*')


def _no_duplicates(pairs):
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError('a key is repeated')
    return dict(pairs)


def _approval_evidence(content, dev_promotion=False):
    """The approval evidence document, strictly: any other shape is a ValueError, never a default.

    Returns (ApprovalEvidence, the document as parsed). The reader is total: unknown keys, a
    repeated key, a wrong type or an identifier that does not parse refuse the whole document.
    Without ``dev_promotion`` the document is the schema 1 one, read as it always was. With it, the
    document is the schema 2 one: the same keys plus the section ``dev_promotion``, and no number
    JSON cannot write back (the report copies sections of the document).
    """
    from distroless_factory.lifecycle.identity import UnitId

    def need(condition, problem):
        if not condition:
            raise ValueError(problem)

    def text(value, what, optional=False):
        need((optional and value is None) or (isinstance(value, str) and value.isascii() and value.isprintable()
                                               and 0 < len(value) <= 512), f'{what} is not a short ASCII text')
        return value

    version = EVIDENCE_PROMOTION_SCHEMA_VERSION if dev_promotion else EVIDENCE_SCHEMA_VERSION
    keys = _EVIDENCE_KEYS | {_PROMOTION_SECTION} if dev_promotion else _EVIDENCE_KEYS
    need(len(content) <= MAX_EVIDENCE_BYTES, f'more than {MAX_EVIDENCE_BYTES} bytes')
    document = json.loads(content.decode('utf-8'), object_pairs_hook=_no_duplicates)
    if dev_promotion and isinstance(document, dict):
        need(_PROMOTION_SECTION in document,
             f'the evidence has no {_PROMOTION_SECTION} section: the policy asks for the proof of the DEV promotion')
        json.dumps(document, allow_nan=False)    # ValueError for NaN, Infinity or a float out of range
    need(isinstance(document, dict) and set(document) == keys, 'the keys are not the ones of the evidence')
    need(document['record'] == EVIDENCE_RECORD and document['schema_version'] == version
         and type(document['schema_version']) is int, f'not an approval evidence of schema {version}')
    need(isinstance(document['sources'], dict), 'sources is not an object')
    need(isinstance(document['coverage'], list) and isinstance(document['smoke'], list),
         'coverage and smoke are lists')
    coverage = []
    for item in document['coverage']:
        need(isinstance(item, dict) and set(item) == _COVERAGE_KEYS, 'a coverage statement has other keys')
        need(type(item['required']) is bool, 'coverage required is not a boolean')
        need(isinstance(item['members'], list) and all(isinstance(name, str) for name in item['members']),
             'coverage members is not a list of names')
        coverage.append(approval_policy.CoverageEvidence(
            UnitId.parse(text(item['unit'], 'coverage unit')), item['required'],
            text(item['gate'], 'coverage gate', optional=True), text(item['result'], 'coverage result', optional=True),
            tuple(item['members'])))
    smoke = []
    for item in document['smoke']:
        need(isinstance(item, dict) and set(item) == _SMOKE_KEYS, 'a smoke summary has other keys')
        text(item['run'], 'smoke run')
        text(item['attempt'], 'smoke attempt')
        for key in ('platforms', 'digests'):
            need(isinstance(item[key], dict) and all(isinstance(value, str) for value in item[key].values()),
                 f'smoke {key} is not an object of texts')
        smoke.append(approval_policy.SmokeEvidence(
            UnitId.parse(text(item['unit'], 'smoke unit')), ReleaseId.parse(text(item['release'], 'smoke release')),
            text(item['result'], 'smoke result'), tuple(item['platforms'].items()), tuple(item['digests'].items())))
    proof = None
    if dev_promotion:
        section = document[_PROMOTION_SECTION]
        need(isinstance(section, dict) and set(section) == _PROMOTION_KEYS,
             'the proof of the DEV promotion has other keys')
        reading = section['reading']
        need(isinstance(reading, dict) and set(reading) == _READING_KEYS, 'the DEV reading has other keys')
        for key in ('run', 'attempt'):
            need(isinstance(reading[key], str) and _RUN_NUMBER.fullmatch(reading[key]) is not None,
                 f'the {key} of the DEV reading is not a number')
        need(type(reading['exit_code']) is int, 'the exit code of the DEV reading is not an integer')
        need(type(reading['complete']) is bool, 'complete of the DEV reading is not a boolean')
        need(reading['coherent'] is None or type(reading['coherent']) is bool,
             'coherent of the DEV reading is not a boolean or null')
        need(type(section['approval_binds_release']) is bool, 'approval_binds_release is not a boolean')
        need(isinstance(section['units'], list), 'the units of the DEV promotion are not a list')
        units = []
        for item in section['units']:
            need(isinstance(item, dict) and set(item) == _PROMOTION_UNIT_KEYS,
                 'a unit of the DEV promotion has other keys')
            need(isinstance(item['members'], dict), 'the members of a unit of the DEV promotion are not an object')
            members = []
            for name, found in item['members'].items():
                need(isinstance(found, dict) and set(found) == _PROMOTION_MEMBER_KEYS,
                     'a member of the DEV promotion has other keys')
                members.append(approval_policy.DevMemberEvidence(
                    text(name, 'DEV promotion member'), text(found['candidate'], 'DEV candidate digest'),
                    text(found['stable'], 'DEV stable digest', optional=True),
                    text(found['hold'], 'DEV hold', optional=True)))
            units.append(approval_policy.DevUnitEvidence(
                UnitId.parse(text(item['unit'], 'DEV promotion unit')), text(item['outcome'], 'DEV promotion outcome'),
                text(item['effects'], 'DEV promotion effects'), tuple(members)))
        proof = approval_policy.DevPromotionEvidence(
            Environment(text(section['environment'], 'DEV promotion environment')),
            ReleaseId.parse(text(section['release'], 'DEV promotion release')),
            text(section['source_sha'], 'DEV promotion source_sha'),
            OperationId.parse(text(section['operation'], 'DEV promotion operation')),
            reading['run'], reading['attempt'], text(reading['conclusion'], 'DEV reading conclusion'),
            reading['exit_code'], reading['complete'], reading['coherent'], section['approval_binds_release'],
            tuple(units))
    evidence = approval_policy.ApprovalEvidence(
        ReleaseId.parse(text(document['release'], 'release')), text(document['source_sha'], 'source_sha'),
        text(document['source_run'], 'source_run'), text(document['source_attempt'], 'source_attempt'),
        tuple(coverage), tuple(smoke), proof)
    return evidence, document


def _policy_report(args, state, started_at, finished_at):
    environment = Environment(args.env)
    policy = approval_policy.policy_for(environment)
    # The version follows the policy of the environment alone, whatever the outcome of the invocation.
    promotion = policy is not None and policy.dev_promotion
    return {
        'record': POLICY_REPORT_RECORD,
        'schema_version': POLICY_REPORT_PROMOTION_SCHEMA_VERSION if promotion else POLICY_REPORT_SCHEMA_VERSION,
        'command': args.command, 'environment': environment.value, 'op_id': str(args.op_id),
        'exit_code': state['code'], 'outcome': OUTCOMES[state['code']], 'decision': state['decision'],
        'policy': None if policy is None else {'id': policy.policy_id, 'smoke_platforms': list(policy.smoke_platforms),
                                               **({'dev_policies': list(policy.dev_policies)} if promotion else {})},
        **({'origin': state['origin']} if promotion else {}),
        'release': state['release'], 'plan': state['plan'], 'destination_gates': state['destination'],
        'verifier': state['verifier'], 'evidence': state['evidence'],
        'refusals': [{'gate': item.gate.value, 'detail': item.detail} for item in state['refusals']],
        'write': state['write'], 'error': state['error'],
        'provenance': {'caller_arn': state['caller'], 'config_sha256': state['config_sha256'],
                       'policies': state['policies'],
                       'executor': {'package': 'distroless-factory', 'revision': REVISION, 'version': __version__},
                       'started_at': _instant(started_at), 'finished_at': _instant(finished_at)},
    }


def approve_by_policy(args, *, compose=None, wall_clock=None):
    """Approve one release by the policy of its environment; returns the exit code.

    In order, and nothing is written before the last step: the evidence document is read (exit 2
    if it is not one); the ports are composed and the identity preflight matches; the Release is
    re-read by the exact identifier; an approval that already exists ends the command with no
    write (ALREADY_APPROVED); the plan of this release must block it for the missing approval
    alone, and the destination gates must pass; the verifier gives TRUST and SCAN for every
    member; ``approval_policy.decide`` judges all of it with the evidence; only an approved
    decision writes the approval create-once, which is read back. Exit 0 APPROVED or
    ALREADY_APPROVED (and READY_FOR_VERIFIER with ``--before-verifier``, which stops before the
    verifier and never writes); 1 refused by a gate; 2 invocation, configuration or evidence document;
    3 a read or the verifier did not conclude; 70 defect. No exit but 0 follows a write, except a
    read-back that does not match (3).

    The environment chooses the policy, and with it the schema of the evidence document and of the
    report. A policy that asks for the DEV promotion (HOM; CL-12 recorte DEV §3.2) approves before
    the copy, when the destination has neither the record nor the images of the release. So the
    command composes two environments, one after the other, each with its own identity preflight,
    and every port it calls is of exactly one of them:

    - the origin (DEV): the Release is the original record of DEV, listed with one version and read
      by the exact identifier; the approval of DEV is read there; the verifier gives TRUST and SCAN
      by digest in the registry of DEV. What blocks the release comes from the promotion policy of
      the destination (``precopy_block_reasons``), since no plan of the destination can see the
      release yet. Everything that needs no verifier is judged here, and a refusal ends the command
      before the destination is composed;
    - the destination (HOM): the approval that may already exist, the gates of the destination
      and, at the end, the only write and its read-back.

    Nothing is read in the destination for the release, and nothing is written in the origin.
    """
    from distroless_factory import composition
    from distroless_factory.adapters.release_codec import encode_release
    from distroless_factory.adapters.verifier_report import VerifierEvidenceError
    compose = composition.compose if compose is None else compose
    wall_clock = _wall_clock if wall_clock is None else wall_clock
    started_at = wall_clock()
    environment = Environment(args.env)
    state = {'code': DONE, 'decision': None, 'release': None, 'plan': None, 'destination': None, 'verifier': None,
             'evidence': None, 'refusals': (), 'write': None, 'error': None, 'caller': None,
             'config_sha256': None, 'policies': [],
             'origin': {'environment': Environment.DEV.value, 'caller_arn': None, 'approval': None}}
    try:
        policy = approval_policy.policy_for(environment)
        promotion = policy is not None and policy.dev_promotion
        try:
            with open(args.evidence, 'rb') as handle:
                content = handle.read(MAX_EVIDENCE_BYTES + 1)
            evidence, document = _approval_evidence(content, promotion)
        except (OSError, ValueError, IdentityError) as error:
            raise _Stop(INVALID_INVOCATION, 'EVIDENCE', f'--evidence is not an approval evidence: '
                        f'{type(error).__name__}: {error}', error) from error
        state['evidence'] = {'sha256': hashlib.sha256(content).hexdigest(), 'coverage': document['coverage'],
                             'smoke': document['smoke'], 'sources': document['sources']}
        if promotion:
            state['evidence'][_PROMOTION_SECTION] = document[_PROMOTION_SECTION]
        if policy is None:
            state['refusals'] = (approval_policy.Refusal(approval_policy.ApprovalGate.POLICY,
                                                         f'{environment.value} has no approval policy'),)
            state['decision'] = POLICY_REFUSED
            raise _Stop(DECLINED, 'POLICY', f'{environment.value} has no approval policy')
        if not isinstance(REVISION, str) or _PINNED_REVISION.fullmatch(REVISION) is None:
            raise _Stop(INVALID_INVOCATION, 'EXECUTOR', 'an approval by policy is written only by a pinned build '
                        'of the package: the revision names the policy that was applied')

        def composition_of(target):
            """The composition of ``target`` and the ARN of its caller; a refusal is an invalid invocation."""
            invocation = composition.Invocation(composition.Command.PLAN, args.config, target, args.op_id,
                                                release=args.release)
            try:
                found = compose(invocation)
            except composition.PreflightRefused as error:
                state['config_sha256'] = error.config_sha256
                raise _Stop(INVALID_INVOCATION, 'PREFLIGHT', str(error), error) from error
            except composition.ConfigurationError as error:
                state['config_sha256'] = error.config_sha256
                raise _Stop(INVALID_INVOCATION, 'CONFIGURATION', error.detail, error) from error
            return found, found.preflight.observed.arn if found.preflight.observed is not None else None

        # The origin is where the Release and its images are: the environment itself, or DEV for a
        # policy that asks for the DEV promotion. ``composed`` and ``ports`` are always of the origin.
        origin = Environment.DEV if promotion else environment
        composed, caller = composition_of(origin)
        ports = composed.ports
        state['config_sha256'] = composed.config_sha256
        state['policies'] = [{'path': item.path, 'sha256': item.sha256} for item in composed.policies]
        if promotion:
            state['origin']['caller_arn'] = caller
        else:
            state['caller'] = caller
        # The composition is the one of a plan, which reads only. This command writes, so it asks of
        # the configuration what CL-09 §3.3 asks of a command that writes: the real clock and the
        # canonical keys. Checked before any read of a record.
        if composed.configuration.clock != 'system' or composed.configuration.records.base_prefix != '':
            raise _Stop(INVALID_INVOCATION, 'CONFIGURATION',
                        "an approval by policy needs clock 'system' and base_prefix ''")
        producers = tuple(ports.policies.accepted_producers())
        ref = _release_ref(args.release, producers)
        if promotion and ref.release_id not in ports.releases.release_ids(ref.producer):
            # The listing is the one of the plan: every record of the producer has exactly one
            # version, or the read does not conclude. The Release read next is that original one.
            raise _Stop(INVALID_INVOCATION, 'RELEASE',
                        f'--release {args.release}: no Release is registered for this identifier')
        registered = ports.releases.release_record(ref)
        if registered is None:
            raise _Stop(INVALID_INVOCATION, 'RELEASE',
                        f'--release {args.release}: no Release is registered for this identifier')
        release = registered.release
        try:
            units = [str(unit) for unit in release.units]
        except SelectionError as refused:
            raise _Stop(INVALID_INVOCATION, 'RELEASE', f'--release {args.release}: the registered '
                        f'release is not made of catalog units: {refused}', refused) from refused
        source_run = str(registered.provenance['source_run'])
        source_attempt = str(registered.provenance['source_attempt'])
        state['release'] = {
            'release_id': str(ref.release_id), 'source_sha': release.source_sha, 'units': units,
            'digests': {image.artifact: image.digest for image in release.images},
            'source_run': source_run, 'source_attempt': source_attempt,
            'release_sha256': hashlib.sha256(encode_release(release, registered.provenance)).hexdigest()}

        def already_approved(records):
            """End the command, with no write, when ``records`` already has the approval of this release."""
            existing = records.approval_record(ref, environment)
            if existing is not None:
                # Create-once: the release is approved already, by whoever wrote that record. Nothing is
                # judged and nothing is written again.
                state['decision'] = ALREADY_APPROVED
                state['write'] = {'outcome': None, 'detail': 'an approval of this release already exists',
                                  'read_back': {'approver': existing.approver,
                                                'approved_at': _instant(existing.approval.approved_at)}}
                raise _Stop(DONE, 'ALREADY_APPROVED', 'an approval of this release already exists')

        origin_approver = None
        if not promotion:
            records, destination = ports.releases, composed.destination
            already_approved(records)
            plan = plan_promotion(ports, environment, args.op_id, requested=ref)
            mine = [item for item in plan.decisions if item.release == ref]
            reasons = tuple(mine[0].reasons) if len(mine) == 1 else ()
            state['plan'] = {'status': plan.status.value,
                             'release_status': mine[0].status.value if len(mine) == 1 else None,
                             'reasons': [reason.value for reason in reasons]}
        else:
            # The approval of the origin, read there. Its absence and its approver are judged by the
            # rule, with everything else that needs no verifier, before the destination is composed.
            approved = ports.releases.approval_record(ref, origin)
            if approved is not None:
                origin_approver = approved.approver
                state['origin']['approval'] = {'approver': approved.approver,
                                               'approved_at': _instant(approved.approval.approved_at)}
            # No plan of the destination can see the release before the copy: the reasons are the
            # ones its promotion policy already gives. The plan section has no status of a plan.
            reasons = approval_policy.precopy_block_reasons(ports.policies.promotion(environment), release,
                                                            producers, ports.policies.quarantined())
            state['plan'] = {'status': None, 'release_status': None, 'reasons': [reason.value for reason in reasons]}
            early = approval_policy.decide(environment, release, source_run, source_attempt, reasons, None, evidence,
                                           origin_approver=origin_approver)
            refused = [item for item in early.refusals if item.detail != approval_policy.NOT_EVALUATED]
            if refused:
                state['refusals'], state['decision'] = early.refusals, POLICY_REFUSED
                raise _Stop(DECLINED, 'REFUSED', 'refused before the verifier: '
                            + '; '.join(f'{item.gate.value}: {item.detail}' for item in refused))
            # Only now the destination: its identity, the approval it may already have, its gates.
            target, state['caller'] = composition_of(environment)
            if target.configuration.clock != 'system' or target.configuration.records.base_prefix != '':
                raise _Stop(INVALID_INVOCATION, 'CONFIGURATION',
                            "an approval by policy needs clock 'system' and base_prefix ''")
            if target.config_sha256 != composed.config_sha256 or tuple(target.policies) != tuple(composed.policies):
                raise _Stop(INVALID_INVOCATION, 'CONFIGURATION',
                            'the origin and the destination do not read the same configuration and policies')
            records, destination = target.ports.releases, target.destination
            already_approved(records)
        checks = destination()
        passed = gates_passed(checks)
        state['destination'] = _gates(checks, passed)
        before = approval_policy.decide(environment, release, source_run, source_attempt, reasons, None, evidence,
                                        origin_approver=origin_approver)
        waiting = [item for item in before.refusals if item.detail != approval_policy.NOT_EVALUATED]
        if waiting or passed is not True:
            # A fact that needs no verifier already refuses: the verifier does not run.
            state['refusals'] = before.refusals if passed is True else before.refusals + (approval_policy.Refusal(
                approval_policy.ApprovalGate.DESTINATION, 'the gates of the destination did not pass'
                if passed is False else 'the gates of the destination did not conclude'),)
            state['decision'] = POLICY_REFUSED
            if passed is None and not waiting:
                state['decision'] = None
                raise _Stop(NOT_CONCLUDED, 'GATES', 'the destination gates did not conclude')
            raise _Stop(DECLINED, 'REFUSED', 'refused before the verifier: '
                        + ('; '.join(f'{item.gate.value}: {item.detail}' for item in waiting)
                           or 'the destination gates did not pass'))
        if args.before_verifier:
            # The first of the two invocations of the workflow: nothing but TRUST and SCAN is left to
            # judge. It tells the caller which digests to pre-fetch for the verifier, and writes nothing.
            state['refusals'] = before.refusals
            state['decision'] = READY
            raise _Stop(DONE, 'READY', 'ready for the verifier')
        # §9.9 of CL-09: the verifier log accepts only the images of the plan it was given. The
        # approval has no executable plan (the release is blocked for the missing approval), so the
        # log receives this operation and the images of the registered release.
        composed.verifier_log.deliver_plan(SimpleNamespace(op_id=args.op_id, release=release))
        results = []
        for image in release.images:
            try:
                found = ports.verifier.verify(origin, ref.producer, image)
            except VerifierEvidenceError as refused:
                # The barrier of CL-09 §9.9 refused the call: nothing was verified, nothing is approved.
                raise _Stop(NOT_CONCLUDED, 'VERIFIER', f'the barrier of the verifier refused the call: {refused}',
                            refused) from refused
            if not isinstance(found, tuple):
                raise _Stop(NOT_CONCLUDED, 'VERIFIER', 'the verifier did not answer a tuple of results')
            results.extend(found)
        state['verifier'] = [{'gate': item.gate.value, 'artifact': item.artifact, 'digest': item.digest,
                              'status': item.status.value} for item in results]
        decision = approval_policy.decide(environment, release, source_run, source_attempt, reasons,
                                          tuple(results), evidence, origin_approver=origin_approver)
        state['refusals'] = decision.refusals
        if not decision.approved:
            state['decision'] = POLICY_REFUSED
            raise _Stop(DECLINED, 'REFUSED', '; '.join(f'{item.gate.value}: {item.detail}'
                                                       for item in decision.refusals))
        approver = approval_policy.policy_approver(decision.policy_id, REVISION)
        approval = Approval(ref, environment, args.approved_at)
        outcome = records.create_approval(approval, approver)
        state['write'] = {'outcome': outcome.value, 'detail': None, 'read_back': None}
        record = records.approval_record(ref, environment)
        if record is None or record.approval != approval or record.approver != approver:
            raise _Stop(NOT_CONCLUDED, 'READ_BACK', 'the read-back does not match the approval written')
        state['decision'] = APPROVED
        state['write'].update(detail=f'approval of {ref.release_id} by {approver} registered ({outcome.value}) '
                                     'and read back',
                              read_back={'approver': record.approver, 'approved_at': _instant(approval.approved_at)})
    except _Stop as stop:
        state['code'] = stop.code
        if stop.code != DONE:
            state['error'] = {'kind': stop.kind, 'detail': stop.detail}
    except (PortError, OSError, ValueError) as error:
        state['code'] = NOT_CONCLUDED
        state['error'] = {'kind': 'NOT_CONCLUDED', 'detail': f'{type(error).__name__}: {error}'}
    except Exception as error:   # noqa: BLE001 -- any other failure is a defect, exit 70
        traceback.print_exception(error, file=sys.stderr)
        state['code'] = DEFECT
        state['error'] = {'kind': 'DEFECT', 'detail': f'{type(error).__name__}: {error}'}
    report = _policy_report(args, state, started_at, wall_clock())
    try:
        sys.stdout.write(json.dumps(report, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + '\n')
    except Exception as error:   # noqa: BLE001
        traceback.print_exception(error, file=sys.stderr)
        state['code'] = DEFECT
    sys.stderr.write(f'{args.command} {args.env} {args.release}: {state["decision"]} '
                     f'{OUTCOMES[state["code"]]} (exit {state["code"]})\n')
    return state['code']


def _release_ref(text, producers):
    """The ReleaseRef of an approval's --release, resolved against the accepted producers (the
    same way plan/promote resolve it, CL-09 §7.3): the producer and its immutable ids are part
    of the release identity the approval binds, read from the policy, never from the text alone.
    Exactly one accepted producer must match, else the invocation is refused."""
    repository, separator, release_id_text = text.rpartition('@')
    try:
        release_id = ReleaseId.parse(release_id_text)
    except IdentityError as error:
        raise _Stop(INVALID_INVOCATION, 'RELEASE', f'--release {text}: {error}', error) from error
    candidates = [item for item in producers if not separator or item.repository == repository]
    if len(candidates) != 1:
        raise _Stop(INVALID_INVOCATION, 'RELEASE',
                    f'--release {text}: {len(candidates)} accepted producer(s) match, exactly one is needed')
    return ReleaseRef(candidates[0], release_id)


def main(argv=None, *, catalog=None, compose=None, wall_clock=None, make_records=None):
    """Run one command and return its exit status.

    ``catalog`` defaults to the catalog domain module, ``compose`` to the composition root,
    ``wall_clock`` to the system time of the report and ``make_records`` to the records-only
    composition of the writers; tests pass stand-ins.
    """
    root = parser()
    args = root.parse_args(argv)
    if args.command == 'units':
        if catalog is None:
            from distroless_factory.catalog import units as catalog
        if args.action == 'list':
            return list_units(catalog, args.format)
        return validate_units(catalog, args.names, args.format)
    if args.command in ('register-release', 'approve'):
        if args.command == 'approve':
            _approval_forms(args, root.writers['approve'])
        return _run_writer(args, make_records or _records_only, wall_clock or _wall_clock)
    if args.command == 'approve-by-policy':
        return approve_by_policy(args, compose=compose, wall_clock=wall_clock)
    _combinations(args, root.operational)
    return operate(args, compose=compose, wall_clock=wall_clock)
