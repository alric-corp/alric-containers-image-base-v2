"""The evidence channel of the real verifier: ``VerifierRecord`` into the CL-09 ``VerificationEvidence``.

KI-20 part 2 (#64). The composition gives the default verifier the channel
``lambda: project(verifier.records())``; the ``VerifierCallLog`` of CL-09 §9.9 reads it once
per call and checks the last evidence against the call (C-1, C-5, C-6). The rules are those
of CL-14 §4.3 to §4.5 (text of the session D, ``4c56bc2``):

- ``environment`` and ``image``: the call the verifier received, the whole image (artifact,
  build tag and digest), checked by C-5 and not serialized;
- ``cosign`` and ``trivy``: the read **before** the scans. ``source`` is ``RUNNING_TOOL`` when
  the version was read and ``NOT_DETERMINED`` when not, with ``executed`` null; ``pinned`` is
  the verifier's pin, always known, also when nothing was read. The read after the scans never
  enters the evidence;
- ``vulnerability_db``: ``source`` follows the version (``VulnerabilityDB.Version`` as text);
  ``updated_at`` and ``downloaded_at`` as below, or null when not read; ``digest`` always null,
  since Trivy prints none and the workflow's own download record is not a read of the verifier;
- ``scan``: the counts by severity and by class the scan policy gave (X-16, CL-14 §9.5), or null
  when it gave none; counts only, no finding and no text;
- ``cause``: the record's, decided where the verifier raised (CL-14 §4.4); the ``result`` is
  not projected, the decorator derives it from the call.

Instants, decision D-P1 (owner, #17 6731215783 and 6732206239): the time Trivy printed (0 to 9
fraction digits, ``Z`` or an offset) becomes the CL-09 §9.4 instant in UTC,
``AAAA-MM-DDTHH:MM:SS.ffffffZ``, by ``verifier.utc_microseconds``: the offset applied, the
fraction **truncated** to six digits and never rounded, completed with zeros when shorter.
Declared loss: the digits below the microsecond do not reach the report, and two instants
that differ only there become equal; no rule of the contracts compares database instants.
Example of the J2: ``UpdatedAt`` ``2026-11-07T12:52:01.765289267Z`` becomes
``2026-11-07T12:52:01.765289Z``. The verifier reads no instant it could not convert, so every
instant read projects to a valid value.

Pure: a function of the records, with no clock, no I/O and no state; the same records give
the same evidence on every read, which keeps the ``k - 1`` evidences already checked equal
(C-1). One verifier per composition: a verifier reused across invocations brings records the
barrier refuses.
"""
from distroless_factory.adapters.verifier import (
    DatabaseVersion, Reading, ToolVersion, VerifierRecord, utc_microseconds,
)
from distroless_factory.adapters.verifier_report import (
    DatabaseEvidence, Source, ToolEvidence, VerificationEvidence,
)
from distroless_factory.lifecycle.model import ImageCandidate


def project(records: tuple[VerifierRecord, ...]) -> tuple[VerificationEvidence, ...]:
    """One evidence per record, in call order."""
    return tuple(evidence(record) for record in records)


def evidence(record: VerifierRecord) -> VerificationEvidence:
    """The evidence of one call (CL-14 §4.3)."""
    return VerificationEvidence(record.environment, ImageCandidate(record.artifact, record.digest, record.build_tag),
                                record.cause, _tool(record.cosign), _tool(record.trivy),
                                _database(record.vulnerability_db), record.scan)


def _tool(version: ToolVersion) -> ToolEvidence:
    executed = version.executed
    if executed.determined:
        return ToolEvidence(Source.RUNNING_TOOL, version.pinned, executed.value)
    return ToolEvidence(Source.NOT_DETERMINED, version.pinned, None)


def _instant(reading: Reading) -> str | None:
    return utc_microseconds(reading.value) if reading.determined else None


def _database(database: DatabaseVersion) -> DatabaseEvidence:
    source = Source.RUNNING_TOOL if database.version.determined else Source.NOT_DETERMINED
    return DatabaseEvidence(source, database.version.value, _instant(database.updated_at),
                            _instant(database.downloaded_at), None)
