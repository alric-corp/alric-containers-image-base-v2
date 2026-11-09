"""``ScanJudge`` of DEC-23 (Owner, 2026-11-07): the DEV scan policy over the Trivy report.

This is the injected scan policy the ``ArtifactVerifier`` of CL-14 calls after it runs Trivy,
per platform, bound to the candidate's digest. The verifier already proved the report is the
pinned Trivy's, schema 2, for the exact reference and platform, and parsed it into
``PlatformScan`` objects; a report that could not conclude, was unreadable, named another
digest or lacked a required field never reaches here (it is ``Indeterminate`` in the verifier,
never PASSED). This judge decides only the policy over the parsed findings.

DEC-23, verbatim decision of the Owner, for DEV only:

- a fixable CRITICAL or HIGH vulnerability: FAILED;
- a confirmed secret: FAILED;
- MEDIUM/LOW: recorded and reported, no failure by severity in this DEV cut;
- vulnerabilities without a fix: recorded explicitly, without claiming an absence of CVEs;
- scanner without conclusion, unreadable result, incompatible origin/digest, or a missing
  required metadata field: never PASSED (handled by the verifier, upstream of this judge).

It does not reduce the decision to exit code 0, does not fabricate counts and is no AlwaysPass:
the counts come from the real findings the verifier parsed, and the detail records them. This
policy is DEV only and does not settle HOM/production, quarantine or future exceptions.

Premise registered (confirmed secret): a *confirmed secret* is any secret finding the pinned
Trivy reports after its own built-in rules, i.e. every entry in ``PlatformScan.secrets``. Trivy
only emits a secret finding when its rule matched; the Factory does not re-judge the match, and
never reads the secret value (``Match``/``Code`` are not parsed). shortcut: this trusts Trivy's
built-in secret rules as-is; revisit if the Owner adds an allowlist of accepted secret rules.

``FAILABLE_SEVERITIES`` is CRITICAL and HIGH. A vulnerability is *fixable* when Trivy reports a
non-empty ``FixedVersion`` (Trivy fills it only when a fixed version exists); ``Status`` is
recorded but the fix decision rests on ``FixedVersion`` (the ``--ignore-unfixed`` the build used
is not applied here, so unfixed findings are present and recorded). Pure: no I/O, no clock.
"""
from distroless_factory.adapters.verifier import Conclusion, PlatformScan
from distroless_factory.lifecycle.model import ImageCandidate

FAILABLE_SEVERITIES = ('CRITICAL', 'HIGH')


def _is_fixable(finding) -> bool:
    """A vulnerability with a fix available: Trivy fills FixedVersion only when one exists."""
    return bool(finding.fixed_version)


class DecScanJudge:
    """The DEC-23 scan policy; satisfied only when no fixable CRITICAL/HIGH and no secret."""

    def judge(self, environment, image: ImageCandidate,
              scans: tuple[PlatformScan, ...]) -> Conclusion:
        if not isinstance(scans, tuple) or not scans \
                or not all(isinstance(scan, PlatformScan) for scan in scans):
            # Defensive: the verifier passes a non-empty tuple of PlatformScan. An empty or wrong
            # shape is not a clean scan, so never satisfied.
            return Conclusion(False, 'the scan policy received no readable platform scan')

        failing_vulns, secrets = [], []
        counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'UNKNOWN': 0, 'OTHER': 0}
        unfixed = 0
        for scan in scans:
            for finding in scan.findings:
                bucket = finding.severity if finding.severity in counts else 'OTHER'
                counts[bucket] += 1
                if not _is_fixable(finding):
                    unfixed += 1
                elif finding.severity in FAILABLE_SEVERITIES:
                    failing_vulns.append(f'{scan.platform} {finding.severity} {finding.vulnerability_id} '
                                         f'({finding.package} {finding.installed_version}->{finding.fixed_version})')
            for secret in scan.secrets:
                secrets.append(f'{scan.platform} {secret.severity} {secret.rule_id}')

        # The detail records counts and the unfixed total explicitly, and never claims "no CVEs".
        tally = ', '.join(f'{name}={counts[name]}' for name in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')
                          if counts[name]) or 'no vulnerabilities reported by this scan'
        detail_parts = [f'vulnerabilities by severity: {tally}',
                        f'without an available fix: {unfixed} (recorded, not a claim of no CVEs)',
                        f'secrets: {len(secrets)}']

        if failing_vulns or secrets:
            reasons = []
            if failing_vulns:
                reasons.append('fixable CRITICAL/HIGH: ' + '; '.join(sorted(failing_vulns)))
            if secrets:
                reasons.append('confirmed secrets: ' + '; '.join(sorted(secrets)))
            return Conclusion(False, 'FAILED by DEC-23 — ' + ' | '.join(reasons)
                              + ' || ' + '; '.join(detail_parts))
        # No fixable CRITICAL/HIGH and no secret: satisfied. MEDIUM/LOW and unfixed are recorded.
        return Conclusion(True, 'PASSED by DEC-23 (no fixable CRITICAL/HIGH, no secret) — '
                          + '; '.join(detail_parts))
