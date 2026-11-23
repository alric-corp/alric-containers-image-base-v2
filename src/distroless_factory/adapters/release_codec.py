"""Canonical, closed JSON documents for the DEV release records (CL-12, recorte DEV).

Two create-once records live under the records bucket and are read back after the write:

- a release record: the immutable content of one build (its canonical units, the members,
  their digests, the source commit) plus the adapter-level provenance that binds the record
  to the build run and to the verifiable build, scan and signature evidence the executor
  produced. The provenance travels in the JSON and is read back; it names no new domain
  type (the pure ``Release`` is unchanged). The number of units decides the schema (CL-12
  recorte DEV §4.2): one unit is schema 1, with ``unit`` and one ``signature`` reference and
  the bytes it always had; two or more are schema 2, with ``units`` and one ``signatures``
  entry per unit (§4.3). Each ``Release`` has exactly one representation, and a stored
  record is never converted;
- an approval record: a release admitted to one environment's soak, bound to the exact
  release and to the identity of the approver. Since #219 slice 1b-2 the approver is the
  policy that approved the release, ``policy:<id>@<revision>`` (CL-12 recorte DEV §3.1 and
  §3.2); a record written before, by the retired approval given by a person, names the
  ``login:actor_id`` its workflow verified, and is read as it is.

Encoding validates caller input before storage is touched. Decoding treats every invalid
persisted representation as an integrity error; it never repairs bytes. The representation
and the exception boundaries follow ``receipt_codec`` / ``state_codec`` (G2 §8.1 item 2): a
decoder returns a small carrier that re-encodes byte-for-byte, so ``_decode`` can enforce the
canonical round-trip over both the domain object and its adapter-level fields.
"""
from dataclasses import dataclass
import re

from distroless_factory.adapters.json_records import (
    _decode, _dump, _identity, _object, _parse_release, _release_payload, _require, _text,
)
from distroless_factory.adapters.receipt_codec import _instant, _parse_instant
from distroless_factory.lifecycle.identity import BuildTag
from distroless_factory.lifecycle.model import (
    Approval, Environment, ImageCandidate, Release,
)

# Adapter-level provenance (CL-12 recorte DEV). Each reference is text the executor fills
# with a verifiable pointer; the record carries them as given and reads them back, and never
# invents a value (lesson 5: request and read-back are different things). A pointer is a
# non-blank single-line printable-ASCII string, never a secret.
_RUN = re.compile(r'[1-9][0-9]*')
_ATTEMPT = re.compile(r'[1-9][0-9]*')
_REF = re.compile(r'[\x21-\x7e]{1,512}')
_APPROVER = re.compile(r'[\x21-\x7e]{1,256}')

# The top-level and provenance fields of each schema (CL-12 recorte DEV §4.2): the reader is
# total, so a document with any other set of fields is refused, in both schemas.
_RELEASE_COMMON = {'record', 'schema_version', 'ref', 'source_sha', 'images', 'provenance'}
_RELEASE_FIELDS = {1: _RELEASE_COMMON | {'unit'}, 2: _RELEASE_COMMON | {'units'}}
_IMAGE_FIELDS = {'artifact', 'digest', 'build_tag'}
_PROVENANCE_COMMON = {'source_run', 'source_attempt', 'build_evidence', 'scan_evidence'}
_PROVENANCE_FIELDS = {1: _PROVENANCE_COMMON | {'signature'}, 2: _PROVENANCE_COMMON | {'signatures'}}
_PROVENANCE_SHAPE = {
    1: 'provenance must carry exactly source_run, source_attempt, build_evidence, '
       'scan_evidence and signature',
    2: 'the provenance of a release of two or more units must carry exactly source_run, '
       'source_attempt, build_evidence, scan_evidence and signatures',
}
_APPROVAL_FIELDS = {'record', 'schema_version', 'release', 'environment', 'approved_at', 'approver'}


@dataclass(frozen=True)
class ReleaseRecord:
    """A parsed release record: the pure ``Release`` and its adapter-level provenance."""

    release: Release
    provenance: dict


@dataclass(frozen=True)
class ApprovalRecord:
    """A parsed approval record: the pure ``Approval`` and the approver identity it binds."""

    approval: Approval
    approver: str


def _match(value, pattern, what):
    _require(isinstance(value, str) and pattern.fullmatch(value) is not None,
             f'{what} must match {pattern.pattern}')
    return value


def _image_payload(image):
    _require(isinstance(image, ImageCandidate), 'expected ImageCandidate')
    return {'artifact': _text(image.artifact), 'digest': _text(image.digest),
            'build_tag': _identity(image.build_tag, BuildTag)}


def _parse_image(value):
    _object(value, _IMAGE_FIELDS)
    return ImageCandidate(_text(value['artifact']), _text(value['digest']),
                          BuildTag.parse(_text(value['build_tag'])))


def _schema(units):
    """One unit is schema 1, two or more are schema 2; an empty selection never is a Release."""
    return 1 if len(units) == 1 else 2


def _signatures_payload(value, units):
    """``provenance.signatures`` of schema 2 (CL-12 recorte DEV §4.3): exactly one key per unit.

    A value names the ``sign-dev`` run of that unit, or is ``None`` when the record names none.
    ``None`` does not say the image has no signature and grants no TRUST; a reference is only
    about its own unit. At least one value is a reference, as a one-unit record needs one.
    """
    _require(isinstance(value, dict) and value.keys() == set(units),
             'provenance.signatures must carry exactly one key per unit of the release')
    payload = {unit: None if value[unit] is None
               else _match(value[unit], _REF, f'provenance.signatures[{unit}]') for unit in units}
    _require(any(reference is not None for reference in payload.values()),
             'provenance.signatures must name at least one signature reference')
    return payload


def _provenance_payload(provenance, release, schema):
    _require(isinstance(provenance, dict) and provenance.keys() == _PROVENANCE_FIELDS[schema],
             _PROVENANCE_SHAPE[schema])
    build = release.ref.release_id.build
    payload = {
        'source_run': _match(provenance['source_run'], _RUN, 'provenance.source_run'),
        'source_attempt': _match(provenance['source_attempt'], _ATTEMPT, 'provenance.source_attempt'),
        'build_evidence': _match(provenance['build_evidence'], _REF, 'provenance.build_evidence'),
        'scan_evidence': _match(provenance['scan_evidence'], _REF, 'provenance.scan_evidence'),
    }
    if schema == 1:
        payload['signature'] = _match(provenance['signature'], _REF, 'provenance.signature')
    else:
        payload['signatures'] = _signatures_payload(
            provenance['signatures'], [str(unit) for unit in release.units])
    _require(payload['source_run'] == str(build.run) and payload['source_attempt'] == str(build.attempt),
             'provenance source_run/source_attempt must equal the release id run/attempt')
    return payload


def _release_value(record):
    release = record.release
    units = [str(unit) for unit in release.units]
    schema = _schema(units)
    value = {
        'record': 'release', 'schema_version': schema,
        'ref': _release_payload(release.ref), 'source_sha': _text(release.source_sha),
        'images': [_image_payload(image) for image in release.images],
        'provenance': _provenance_payload(record.provenance, release, schema),
    }
    if schema == 1:
        value['unit'] = units[0]
    else:
        value['units'] = units
    return value


def _parse_release_record(value):
    _require(type(value) is dict, 'unexpected or missing fields')
    schema = value.get('schema_version')
    _require(type(schema) is int and schema in _RELEASE_FIELDS, 'unsupported schema_version')
    _object(value, _RELEASE_FIELDS[schema])
    _require(value['record'] == 'release', 'expected release record')
    images = value['images']
    _require(type(images) is list and images, 'images must be a non-empty list')
    release = Release(_parse_release(value['ref']), _text(value['source_sha']),
                      tuple(_parse_image(image) for image in images))
    units = [str(unit) for unit in release.units]
    if schema == 1:
        _require(len(units) == 1 and units[0] == _text(value['unit']),
                 'the release unit must be the single canonical unit the members cover')
    else:
        # One representation per Release: a one-unit release is schema 1, never schema 2.
        _require(len(units) >= 2, 'a schema 2 release record carries two or more units')
        _require(type(value['units']) is list and value['units'] == units,
                 'units must be the units the members cover, in canonical order')
    return ReleaseRecord(release, _provenance_payload(value['provenance'], release, schema))


def encode_release(release: Release, provenance: dict) -> bytes:
    """Serialize a release record; invalid caller input raises ValueError before storage.

    ``provenance`` binds the record to the build run and to the verifiable build, scan and
    signature evidence; the run and attempt must equal the release id (``r<run>-a<attempt>``).
    A release of one unit carries ``signature`` and is written in schema 1; a release of two
    or more carries ``signatures`` (unit -> reference or ``None``) and is written in schema 2.
    The other form is refused: nothing is converted and nothing is inferred.
    """
    _require(isinstance(release, Release), 'expected Release')
    value = _release_value(ReleaseRecord(release, provenance))
    _parse_release_record(value)
    return _dump(value)


def _encode_release_record(record):
    return _dump(_release_value(record))


def decode_release(body: bytes) -> ReleaseRecord:
    """Read only the exact canonical release representation, including domain invariants."""
    return _decode(body, _parse_release_record, _encode_release_record)


def _approval_value(record):
    approval = record.approval
    _require(isinstance(approval, Approval), 'expected Approval')
    _require(isinstance(approval.environment, Environment), 'expected Environment')
    return {
        'record': 'approval', 'schema_version': 1,
        'release': _release_payload(approval.release),
        'environment': approval.environment.value,
        'approved_at': _instant(approval.approved_at),
        'approver': _match(record.approver, _APPROVER, 'approver'),
    }


def _parse_approval(value):
    _object(value, _APPROVAL_FIELDS)
    _require(value['record'] == 'approval', 'expected approval record')
    _require(type(value['schema_version']) is int and value['schema_version'] == 1,
             'unsupported schema_version')
    approver = _match(value['approver'], _APPROVER, 'approver')
    approval = Approval(_parse_release(value['release']), Environment(_text(value['environment'])),
                        _parse_instant(value['approved_at']))
    return ApprovalRecord(approval, approver)


def encode_approval(approval: Approval, approver: str) -> bytes:
    """Serialize a DEV approval bound to the exact release and to the approver identity."""
    _require(isinstance(approval, Approval), 'expected Approval')
    value = _approval_value(ApprovalRecord(approval, approver))
    _parse_approval(value)
    return _dump(value)


def _encode_approval_record(record):
    return _dump(_approval_value(record))


def decode_approval(body: bytes) -> ApprovalRecord:
    """Read only the exact canonical approval representation."""
    return _decode(body, _parse_approval, _encode_approval_record)
