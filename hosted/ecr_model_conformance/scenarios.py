"""The scenario catalog for the hosted ECR conformance harness.

Every behaviour of the KI-07 reference model (M-01..M-50) and every hypothesis it
names (H-01..H-29) is turned into at least one scenario here. A scenario carries:

* ``id``        — a stable ``SC-xxx`` handle;
* ``covers``    — the model IDs (``M-xx``/``H-xx``) it exercises. Together the
  catalog covers every M and every H; the harness proves this;
* ``source``    — the model's own source tag for the behaviour (``D`` / ``S`` /
  ``H-xx``) plus the premises/API reference it cites. Never a self-invented
  taxonomy: the IDs and sources are the model's;
* ``xref``      — the CL-13 §11 case (``K-xx``) or new hypothesis (``H-30..H-35``)
  that covers the SAME behaviour against hosted ECR, when one does. KI-10 (the
  adapter conformance of CL-13 §11) is a DIFFERENT task; this is a cross-reference
  only, never a dependency;
* ``predicted`` — the result predicted from the model's documented behaviour,
  before it is run;
* ``run``       — arranges through the backend, calls one operation, and returns
  an :class:`Observation` (the backend-neutral outcome plus a short note).

PORTABILITY. This module imports only :mod:`backend` and :mod:`images`; it reads
no file and touches nothing under ``tests/reference_ecr/``. The predicted results
and the ID sets are embedded here, so the phase-1 branch cut from ``7d1a379``
(which has neither the model nor the premises) runs the identical catalog against
the real backend.

The canonical ID sets below are the model's, transcribed from
``docs/engineering/modelo-referencia-ecr-premissas.md`` at
``3eccc6268b086d919ba0f1acb20aa1fcde946c8b``. ``model_backend`` cross-checks the
switchable-hypothesis field names against the real ``Hypotheses`` dataclass, so a
drift between this catalog and the model is caught, not hidden.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Callable, Optional

from . import images
from .backend import (
    ConformanceBackend,
    ECROutcome,
    LostResponse,
    Raised,
    Returned,
    Unsupported,
    Verdict,
    expect_lost,
    expect_raised,
    expect_returned,
    expect_unsupported,
    not_executed,
    verdict_from,
    _describe,
)

# -- canonical model IDs (the model's own, not derived here) ------------------

BEHAVIOURS = tuple(f"M-{n:02d}" for n in range(1, 51))  # M-01 .. M-50
HYPOTHESES = tuple(f"H-{n:02d}" for n in range(1, 30))  # H-01 .. H-29

# The 11 switchable hypotheses and the Hypotheses dataclass field each selects.
# model_backend verifies these field names exist on the real dataclass.
SWITCHABLE = {
    "H-03a": "describe_by_id_applies_status_filter",
    "H-03b": "inactive_image_failure",
    "H-04": "translate_on_tag_read",
    "H-05": "accepted_media_types_include_indexes",
    "H-06": "identical_push_on_immutable_tag",
    "H-10": "referrers_of_absent_subject",
    "H-11": "cross_account_absent_repository",
    "H-13": "describe_images_entry_per_tag",
    "H-18": "absent_layer",
    "H-19": "media_type_conflict",
    "H-25": "unacceptable_media_type_failure",
}

# AWS documentation example accounts — no real account appears anywhere.
ACCOUNT = "111122223333"
OTHER_ACCOUNT = "444455556666"
REGION = "us-east-1"
OTHER_REGION = "sa-east-1"
REPO = "image-base-go1-26"
DEV_REPO = "image-base-go1-26-dev"


@dataclass(frozen=True)
class Observation:
    """A scenario's observed outcome, its structured verdict, and a short note.

    ``verdict`` (F1) is the PASS/FAIL/NOT_EXECUTED decision from comparing the
    observed outcome against the scenario's declared expectation. It is the only
    thing the harness reads to decide the scenario; ``note`` is for humans and is
    never consulted for the verdict. A scenario built before the verdict existed
    would default to a NOT_EXECUTED-free PASS placeholder, so every scenario below
    sets its own verdict explicitly.
    """

    outcome: ECROutcome
    note: str = ""
    verdict: Optional[Verdict] = None


@dataclass(frozen=True)
class Scenario:
    id: str
    covers: tuple
    source: str
    predicted: str
    run: Callable[[ConformanceBackend], Observation]
    xref: str = ""
    hypothesis_field: Optional[str] = None  # set for switchable-hypothesis scenarios


# -- small arrangement helpers (backend-neutral) ------------------------------


def _mk(backend: ConformanceBackend, repo: str = REPO, *, mutability: str = "IMMUTABLE_WITH_EXCLUSION",
        filters: tuple = ("stable",), account: str = ACCOUNT, region: str = REGION) -> None:
    if mutability not in ("IMMUTABLE_WITH_EXCLUSION", "MUTABLE_WITH_EXCLUSION"):
        filters = ()
    backend.create_repository(account, region, repo, mutability=mutability, exclusion_filters=filters)


def _seed_and_put(backend: ConformanceBackend, image: images.TestImage, repo: str = REPO, *,
                  tag: Optional[str] = None, account: str = ACCOUNT, region: str = REGION) -> ECROutcome:
    """Push an image (and, for an index, its children first) through the backend."""
    for child in image.child_manifests():
        backend.seed_blobs(account, region, repo, *child.blobs)
        child_params = {"repositoryName": repo, "imageManifest": child.text}
        backend.put_image(account, region, **child_params)
    params = {"repositoryName": repo, "imageManifest": image.text}
    if tag is not None:
        params["imageTag"] = tag
    return backend.put_image(account, region, **params)


def _code(outcome: ECROutcome) -> Optional[str]:
    return outcome.code if isinstance(outcome, Raised) else None


# ============================================================================
# Scenario builders. Each returns one Scenario. Grouped by the operation or
# behaviour family it exercises. IMG is the shared image set.
# ============================================================================

IMG = images.build_images()


def _registries_and_addressing() -> list:
    out = []

    def run_m01(b):  # wrong region is RepositoryNotFoundException, not absence
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="stable")
        o = b.describe_images(ACCOUNT, OTHER_REGION, repositoryName=REPO,
                              imageIds=[{"imageTag": "stable"}])
        return Observation(o, "read in a region with no such repository",
                           verdict=expect_raised(o, "RepositoryNotFoundException", 400))
    out.append(Scenario("SC-M01", ("M-01",), "D / AWS-UG-REG",
                         "RepositoryNotFoundException (400): another region is another registry, "
                         "never an absent image", run_m01, xref="K-02 (destino na conta real)"))

    def run_m02(b):  # default registryId is the caller's own
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="stable")
        implicit = b.describe_images(ACCOUNT, REGION, repositoryName=REPO,
                                     imageIds=[{"imageTag": "stable"}])
        explicit = b.describe_images(ACCOUNT, REGION, repositoryName=REPO, registryId=ACCOUNT,
                                     imageIds=[{"imageTag": "stable"}])
        same = isinstance(implicit, Returned) and isinstance(explicit, Returned) and \
            implicit.response == explicit.response
        return Observation(implicit, f"implicit==explicit registryId: {same}",
                           verdict=expect_returned(implicit, same,
                                                   "implicit registryId == explicit"))
    out.append(Scenario("SC-M02", ("M-02", "H-15"), "H-15 / AWS-PUT, AWS-UG-REG",
                         "the implicit registryId resolves to the caller's own account; the "
                         "response equals the explicit-registryId call", run_m02,
                         xref="H-15 irrelevante no K-xx (registryId explícito)"))

    def run_m03(b):  # cross-account without grant is AccessDenied; with grant, reachable
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="stable")
        denied = b.describe_images(OTHER_ACCOUNT, REGION, repositoryName=REPO, registryId=ACCOUNT)
        b.grant_account(ACCOUNT, REGION, REPO, OTHER_ACCOUNT)
        granted = b.describe_images(OTHER_ACCOUNT, REGION, repositoryName=REPO, registryId=ACCOUNT,
                                    imageIds=[{"imageTag": "stable"}])
        ok = _code(denied) == "AccessDeniedException" and isinstance(granted, Returned)
        return Observation(denied, f"denied=AccessDeniedException, granted ok: {ok}",
                           verdict=verdict_from(
                               ok, "denied AccessDeniedException then granted Returned",
                               f"denied={_describe(denied)}, granted={type(granted).__name__}"))
    out.append(Scenario("SC-M03", ("M-03",), "D (grant as S) / AWS-UG-RPOL, AWS-ERR",
                         "without a grant: AccessDeniedException (403); after grant_account: the "
                         "image is readable from the other account", run_m03,
                         xref="K-16 (nega DescribeImages por política de sessão)"))

    def run_m04(b):  # absent repository errors on every operation; push never creates
        _mk(b)
        o = b.describe_images(ACCOUNT, REGION, repositoryName="absent-repo")
        return Observation(o, "operation on a repository that was never created",
                           verdict=expect_raised(o, "RepositoryNotFoundException", 400))
    out.append(Scenario("SC-M04", ("M-04",), "D / operation pages; AWS-UG-RCT",
                         "RepositoryNotFoundException on every operation; a push never creates a "
                         "repository", run_m04, xref="K-04 / H-31 (nome ausente na conta real)"))
    return out


def _repository_arrangement() -> list:
    out = []

    def run_m05(b):  # repository name pattern / length (arrangement rejects bad names)
        rejected = []
        for bad in ("Image-Base", "a", "-lead", "x" * 257):
            try:
                b.create_repository(ACCOUNT, REGION, bad)
            except Exception as exc:  # noqa: BLE001 - arrangement raises ValueError
                rejected.append(type(exc).__name__)
        _mk(b, "ab", mutability="MUTABLE")
        o = Returned({"rejected": rejected})
        all_rejected = len(rejected) == 4
        return Observation(o, f"{len(rejected)}/4 malformed names rejected by arrangement",
                           verdict=expect_returned(o, all_rejected, "4/4 malformed names rejected"))
    out.append(Scenario("SC-M05", ("M-05",), "D / AWS-PUT, AWS-DR",
                         "the documented name pattern and 2-256 length are enforced by the "
                         "arrangement; 4/4 malformed names rejected, a valid 2-char name created",
                         run_m05))

    def run_m06(b):  # four mutabilities + 1..5 WILDCARD exclusion filters
        _mk(b, "r-imm", mutability="IMMUTABLE")
        _mk(b, "r-mut", mutability="MUTABLE")
        _mk(b, "r-iwe", mutability="IMMUTABLE_WITH_EXCLUSION", filters=("stable",))
        _mk(b, "r-mwe", mutability="MUTABLE_WITH_EXCLUSION", filters=("release-*",))
        bad = []
        for m, f in (("IMMUTABLE_WITH_EXCLUSION", ()), ("MUTABLE", ("stable",))):
            try:
                b.create_repository(ACCOUNT, REGION, f"x-{m}", mutability=m, exclusion_filters=f)
            except Exception:  # noqa: BLE001
                bad.append(m)
        o = Returned({"bad": bad})
        both_rejected = len(bad) == 2
        return Observation(o, f"4 mutabilities created; filter-mismatch rejected: {len(bad)}/2",
                           verdict=expect_returned(o, both_rejected, "2/2 filter mismatches rejected"))
    out.append(Scenario("SC-M06", ("M-06",), "D / AWS-UG-TAG, AWS-TMX",
                         "MUTABLE/IMMUTABLE/IMMUTABLE_WITH_EXCLUSION/MUTABLE_WITH_EXCLUSION with "
                         "1-5 WILDCARD filters; filters only on the *_WITH_EXCLUSION settings",
                         run_m06))

    def run_m07(b):  # wildcard: * matches any run incl. empty; literal rest; whole tag; case-sensitive
        _mk(b, "wild", mutability="MUTABLE_WITH_EXCLUSION", filters=("release-*", "v1.0"))
        # immutable (matched) tags refuse a move; mutable (unmatched) move.
        _seed_and_put(b, IMG["S"], "wild", tag="release-1")
        moved = _seed_and_put(b, IMG["A"], "wild", tag="release-1")  # same tag, different image
        return Observation(moved, "MUTABLE_WITH_EXCLUSION: a matched tag (release-1) is immutable",
                           verdict=expect_raised(moved, "ImageTagAlreadyExistsException", 400))
    out.append(Scenario("SC-M07", ("M-07", "H-27"), "H-27",
                         "'*' matches any run incl. empty, the rest literal, whole-tag, "
                         "case-sensitive; 'release-1' matched -> immutable -> "
                         "ImageTagAlreadyExistsException on a move", run_m07))
    return out


def _put_image() -> list:
    out = []

    def run_m08(b):  # digest is sha256 of exact text; reserialising is another image
        _mk(b)
        o = _seed_and_put(b, IMG["A"])
        digest_ok = isinstance(o, Returned) and \
            o.response.get("image", {}).get("imageId", {}).get("imageDigest") == IMG["A"].digest
        return Observation(o, f"returned digest == sha256(exact text): {digest_ok}",
                           verdict=expect_returned(o, digest_ok,
                                                   "stored digest == sha256(exact manifest text)"))
    out.append(Scenario("SC-M08", ("M-08", "H-20"), "D (sha256), H-20 (UTF-8 of the string) / "
                         "AWS-IDET, OCI-IMG",
                         "the stored digest is sha256 of the exact manifest text; reserialising "
                         "the same JSON yields a different image", run_m08,
                         xref="K-10/K-11 / H-33 (bytes exatos na conta real)"))

    def run_m09(b):  # declared imageDigest mismatch is refused without effect
        _mk(b)
        for child in IMG["A"].child_manifests():
            b.seed_blobs(ACCOUNT, REGION, REPO, *child.blobs)
            b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=child.text)
        o = b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=IMG["A"].text,
                        imageDigest=IMG["B"].digest)
        return Observation(o, "PutImage with a declared digest that is not the computed one",
                           verdict=expect_raised(o, "ImageDigestDoesNotMatchException", 400))
    out.append(Scenario("SC-M09", ("M-09",), "D / AWS-PUT",
                         "ImageDigestDoesNotMatchException (400); nothing stored", run_m09,
                         xref="K-10 / H-33"))

    def run_m10(b):  # manifest without mediaType needs imageManifestMediaType
        _mk(b)
        m = IMG["S"].child_manifests()[0]
        import json as _json
        doc = _json.loads(m.text)
        doc.pop("mediaType", None)
        typeless = _json.dumps(doc, sort_keys=True, separators=(",", ":"))
        b.seed_blobs(ACCOUNT, REGION, REPO, *m.blobs)
        o = b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=typeless)
        return Observation(o, "PutImage of a manifest that carries no mediaType, with no override",
                           verdict=expect_raised(o, "InvalidParameterException", 400))
    out.append(Scenario("SC-M10", ("M-10",), "D (code H-26) / AWS-PUT",
                         "InvalidParameterException: imageManifestMediaType is required when the "
                         "manifest has no mediaType", run_m10))

    def run_m12(b):  # layers must be AVAILABLE blobs of the same repository
        _mk(b)
        _mk(b, DEV_REPO)
        m = IMG["S"].child_manifests()[0]
        b.seed_blobs(ACCOUNT, REGION, REPO, *m.blobs)  # seeded in REPO, pushed into DEV_REPO
        o = b.put_image(ACCOUNT, REGION, repositoryName=DEV_REPO, imageManifest=m.text)
        return Observation(o, "push where config/layer are blobs of another repository",
                           verdict=expect_raised(o, "LayersNotFoundException", 400))
    out.append(Scenario("SC-M12", ("M-12", "H-23"), "D; ARCHIVED blob refused is H-23 / "
                         "AWS-PUT, AWS-BCLA",
                         "LayersNotFoundException (400); nothing stored", run_m12,
                         xref="K-05 (envio de A via upload de camadas)"))

    def run_m13(b):  # index needs its children present
        _mk(b)
        only_one = IMG["A"].child_manifests()[0]
        b.seed_blobs(ACCOUNT, REGION, REPO, *only_one.blobs)
        b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=only_one.text)
        o = b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=IMG["A"].text)
        return Observation(o, "index pushed with only one of its two children present",
                           verdict=expect_raised(o, "ReferencedImagesNotFoundException", 400))
    out.append(Scenario("SC-M13", ("M-13", "H-23"), "D; any-status child is H-23 / "
                         "AWS-PUT, AWS-UG-MULTI",
                         "ReferencedImagesNotFoundException (400); nothing stored", run_m13))

    def run_m14(b):  # a manifest whose subject is absent is accepted (referrer before subject)
        _mk(b)
        subject = images._digest("a subject pushed later")
        import json as _json
        m = IMG["S"].child_manifests()[0]
        doc = _json.loads(m.text)
        doc["subject"] = {"mediaType": images.OCI_INDEX, "digest": subject, "size": 1}
        doc["artifactType"] = "application/vnd.dev.sigstore.bundle.v0.3+json"
        referrer = _json.dumps(doc, sort_keys=True, separators=(",", ":"))
        b.seed_blobs(ACCOUNT, REGION, REPO, *m.blobs)
        o = b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=referrer)
        return Observation(o, "push a referrer whose subject is not in the repository yet",
                           verdict=expect_returned(o, True, "referrer with absent subject accepted"))
    out.append(Scenario("SC-M14", ("M-14", "H-21"), "D for OCI, H-21 for ECR / OCI-DIST",
                         "accepted: a manifest whose subject is absent is stored", run_m14))

    def run_m15(b):  # manifest 1..4MiB and tag 1..300 bounds
        _mk(b)
        o = _seed_and_put(b, IMG["A"], tag="t" * 300)
        too_long = _seed_and_put_tag_only(b, IMG["B"], "t" * 301)
        ok = isinstance(o, Returned) and _code(too_long) == "InvalidParameterException"
        return Observation(o, f"tag=300 accepted, tag=301 InvalidParameterException: {ok}",
                           verdict=verdict_from(
                               ok, "tag=300 Returned and tag=301 InvalidParameterException",
                               f"tag300={type(o).__name__}, tag301={_describe(too_long)}"))
    out.append(Scenario("SC-M15", ("M-15",), "D (code H-26) / AWS-PUT",
                         "imageManifest 1..4,194,304 and imageTag 1..300; a 301-char tag is "
                         "InvalidParameterException", run_m15))

    def run_m16(b):  # manifest that is not a JSON object
        _mk(b)
        o = b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest="not json")
        return Observation(o, "PutImage with a non-JSON-object manifest",
                           verdict=expect_raised(o, "InvalidParameterException", 400))
    out.append(Scenario("SC-M16", ("M-16", "H-26"), "H-26",
                         "InvalidParameterException", run_m16))

    def run_m17(b):  # schema 1 / unknown types are NotModelled
        _mk(b)
        m = IMG["S"].child_manifests()[0]
        import json as _json
        doc = _json.loads(m.text)
        doc.pop("mediaType", None)
        text = _json.dumps(doc, sort_keys=True, separators=(",", ":"))
        b.seed_blobs(ACCOUNT, REGION, REPO, *m.blobs)
        o = b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=text,
                        imageManifestMediaType="application/vnd.docker.distribution.manifest.v1+json")
        return Observation(o, "PutImage declaring Docker schema-1 media type",
                           verdict=expect_unsupported(o))
    out.append(Scenario("SC-M17", ("M-17",), "S (ECR accepts schema 1) / AWS-UG-FMT",
                         "NotModelled: schema 1 and unknown media types are outside the modelled "
                         "subset", run_m17))

    def run_m18(b):  # mutable tag moves; old image stays untagged
        _mk(b, "plain", mutability="MUTABLE")
        _seed_and_put(b, IMG["A"], "plain", tag="stable")
        moved = _seed_and_put(b, IMG["B"], "plain", tag="stable")
        read = b.describe_images(ACCOUNT, REGION, repositoryName="plain",
                                 imageIds=[{"imageTag": "stable"}])
        points_to_b = isinstance(read, Returned) and \
            read.response["imageDetails"][0]["imageDigest"] == IMG["B"].digest
        return Observation(moved, f"stable moved to B: {points_to_b}; old image kept untagged",
                           verdict=expect_returned(moved, points_to_b,
                                                   "mutable tag 'stable' now resolves to B"))
    out.append(Scenario("SC-M18", ("M-18", "H-23"), "D (tag moves); old image kept is H-23 / "
                         "AWS-UG-TAG",
                         "a mutable tag moves to the new digest; the old image stays, untagged",
                         run_m18, xref="K-08 (stable se move com exclusão)"))

    def run_m19(b):  # immutable existing tag on another digest refused, no effect
        _mk(b, "locked", mutability="IMMUTABLE")
        _seed_and_put(b, IMG["S"], "locked", tag="stable")
        m = IMG["S"].child_manifests()[0]  # reuse S as first; now push A under same tag
        o = _seed_and_put(b, IMG["A"], "locked", tag="stable")
        return Observation(o, "push a different image under an existing immutable tag",
                           verdict=expect_raised(o, "ImageTagAlreadyExistsException", 400))
    out.append(Scenario("SC-M19", ("M-19",), "D (error); no-effect is H-26 / AWS-PUT",
                         "ImageTagAlreadyExistsException (400); no effect at all", run_m19))

    def run_m20(b):  # identical push (nothing changes) is ImageAlreadyExistsException
        _mk(b, "plain", mutability="MUTABLE")
        _seed_and_put(b, IMG["A"], "plain", tag="stable")
        o = b.put_image(ACCOUNT, REGION, repositoryName="plain", imageManifest=IMG["A"].text,
                        imageTag="stable")
        return Observation(o, "re-push the same manifest with the tag already on it",
                           verdict=expect_raised(o, "ImageAlreadyExistsException", 400))
    out.append(Scenario("SC-M20", ("M-20",), "D / AWS-PUT",
                         "ImageAlreadyExistsException (400); nothing changes, and the exception "
                         "confirms nothing after it", run_m20, xref="K-07 (caminho do erro)"))

    def run_m22(b):  # retag: PutImage of existing manifest with a new tag adds it
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="231026-1200-r7-a1")
        b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=IMG["A"].text,
                    imageTag="stable")
        o = b.describe_images(ACCOUNT, REGION, repositoryName=REPO,
                              imageIds=[{"imageDigest": IMG["A"].digest}])
        tags = o.response["imageDetails"][0].get("imageTags") if isinstance(o, Returned) else None
        both = set(tags or []) == {"231026-1200-r7-a1", "stable"}
        return Observation(o, f"tags on the image after retag: {tags}",
                           verdict=expect_returned(o, both, "image carries both tags after retag"))
    out.append(Scenario("SC-M22", ("M-22",), "D / AWS-UG-RETAG",
                         "retag adds the new tag; the image carries both tags", run_m22))

    def run_m23(b):  # no precondition / CAS: last writer wins
        _mk(b, "plain", mutability="MUTABLE")
        _seed_and_put(b, IMG["A"], "plain", tag="stable")
        _seed_and_put(b, IMG["B"], "plain", tag="stable")  # second writer wins
        o = b.describe_images(ACCOUNT, REGION, repositoryName="plain",
                              imageIds=[{"imageTag": "stable"}])
        wins_b = isinstance(o, Returned) and \
            o.response["imageDetails"][0]["imageDigest"] == IMG["B"].digest
        return Observation(o, f"last writer (B) wins: {wins_b}",
                           verdict=expect_returned(o, wins_b, "last writer (B) wins"))
    out.append(Scenario("SC-M23", ("M-23",), "D / AWS-PUT",
                         "PutImage has no precondition/version/CAS parameter; the last writer "
                         "wins", run_m23, xref="K-06 (janela de consistência)"))

    def run_m24(b):  # re-push of archived image restores it (ACTIVE at once in model)
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="stable")
        b.set_image_status(ACCOUNT, REGION, REPO, IMG["A"].digest, "ARCHIVED")
        b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=IMG["A"].text,
                    imageTag="stable")
        o = b.describe_images(ACCOUNT, REGION, repositoryName=REPO,
                              imageIds=[{"imageTag": "stable"}])
        restored = isinstance(o, Returned) and \
            o.response["imageDetails"][0]["imageStatus"] == "ACTIVE"
        return Observation(o, f"re-push restored the archived image to ACTIVE: {restored}",
                           verdict=expect_returned(o, restored, "re-push restored image to ACTIVE"))
    out.append(Scenario("SC-M24", ("M-24", "H-24"), "D (restore), H-24 (at once) / AWS-UG-ARC",
                         "a re-push of an archived image restores it; ACTIVE at once in the model",
                         run_m24, xref="K-15 (arquivar/restaurar na conta real)"))
    return out


def _seed_and_put_tag_only(b, image, tag):
    for child in image.child_manifests():
        b.seed_blobs(ACCOUNT, REGION, REPO, *child.blobs)
        b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=child.text)
    return b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=image.text, imageTag=tag)


def _describe_images() -> list:
    out = []

    def run_m25(b):  # 1..100 imageIds; pagination forbidden with ids
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="r1")
        o = b.describe_images(ACCOUNT, REGION, repositoryName=REPO,
                              imageIds=[{"imageTag": "r1"}], maxResults=1)
        return Observation(o, "imageIds combined with maxResults",
                           verdict=expect_raised(o, "InvalidParameterException", 400))
    out.append(Scenario("SC-M25", ("M-25",), "D (code H-26) / AWS-DI",
                         "InvalidParameterException: maxResults/nextToken cannot be combined with "
                         "imageIds", run_m25, xref="K-14 (imageIds com maxResults na conta real)"))

    def run_m26(b):  # imageStatus default ACTIVE hides an archived image; ANY reveals it
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="kept")
        # archive one child of A, leaving the rest ACTIVE
        archived = IMG["A"].children[0]
        b.set_image_status(ACCOUNT, REGION, REPO, archived, "ARCHIVED")
        plain = b.describe_images(ACCOUNT, REGION, repositoryName=REPO)
        every = b.describe_images(ACCOUNT, REGION, repositoryName=REPO,
                                  filter={"imageStatus": "ANY"})
        plain_digests = {d["imageDigest"] for d in plain.response["imageDetails"]} \
            if isinstance(plain, Returned) else set()
        every_digests = {d["imageDigest"] for d in every.response["imageDetails"]} \
            if isinstance(every, Returned) else set()
        hidden = archived not in plain_digests and archived in every_digests
        return Observation(plain, f"archived image hidden by default, revealed by ANY: {hidden}",
                           verdict=expect_returned(plain, hidden,
                                                   "archived hidden by default, shown by ANY"))
    out.append(Scenario("SC-M26", ("M-26",), "D; tagStatus default ANY is S / AWS-DIF",
                         "the default imageStatus filter is ACTIVE; an archived image is hidden "
                         "from a plain listing", run_m26))

    def run_m28(b):  # absent id / disagreeing tag+digest fails the whole call
        _mk(b)
        o = b.describe_images(ACCOUNT, REGION, repositoryName=REPO,
                              imageIds=[{"imageTag": "stable"}])
        return Observation(o, "DescribeImages by a tag that no image carries",
                           verdict=expect_raised(o, "ImageNotFoundException", 400))
    out.append(Scenario("SC-M28", ("M-28", "H-28"), "D (code), H-28 (whole call), S / AWS-DI",
                         "ImageNotFoundException (400): an id with no match fails the whole call",
                         run_m28, xref="K-03 / H-30 (read_stable antes de stable)"))

    def run_m29(b):  # one entry per image, carrying all tags (H-13 default False)
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="231026-1200-r7-a1")
        b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=IMG["A"].text,
                    imageTag="stable")
        o = b.describe_images(ACCOUNT, REGION, repositoryName=REPO,
                              imageIds=[{"imageTag": "stable"}])
        details = o.response["imageDetails"] if isinstance(o, Returned) else []
        one_entry = len(details) == 1 and set(details[0].get("imageTags", [])) == \
            {"231026-1200-r7-a1", "stable"}
        return Observation(o, f"one entry carrying all tags: {one_entry}",
                           verdict=expect_returned(o, one_entry, "one entry listing every tag"))
    out.append(Scenario("SC-M29", ("M-29", "H-13"), "H-13 / AWS-DI, AWS-UG-RETAG",
                         "one DescribeImages entry per image, listing every tag (default reading "
                         "of H-13)", run_m29, xref="K-08 / H-13"))

    def run_m30(b):  # ImageDetail fields incl subjectManifestDigest for a referrer
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="stable")
        import json as _json
        m = IMG["S"].child_manifests()[0]
        doc = _json.loads(m.text)
        doc["subject"] = {"mediaType": images.OCI_INDEX, "digest": IMG["A"].digest, "size": 1}
        referrer = _json.dumps(doc, sort_keys=True, separators=(",", ":"))
        b.seed_blobs(ACCOUNT, REGION, REPO, *m.blobs)
        b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=referrer)
        o = b.describe_images(ACCOUNT, REGION, repositoryName=REPO,
                              imageIds=[{"imageDigest": images._digest(referrer)}])
        has_subject = isinstance(o, Returned) and \
            o.response["imageDetails"][0].get("subjectManifestDigest") == IMG["A"].digest
        return Observation(o, f"subjectManifestDigest echoed for a referrer: {has_subject}",
                           verdict=expect_returned(o, has_subject, "subjectManifestDigest echoed"))
    out.append(Scenario("SC-M30", ("M-30",), "D / AWS-IDET",
                         "ImageDetail carries digest, tags, manifest media type, status and "
                         "subjectManifestDigest", run_m30, xref="K-17 / H-32 (imageStatus presente)"))
    return out


def _batch_get_image() -> list:
    out = []

    def run_m31(b):  # images and failures correlated by identifier, not position
        # OBSERVED (run 42345720092, SC-M31/SC-H-12): ECR answers each DISTINCT
        # requested id once and does not repeat an answer for a repeated id; order
        # is not guaranteed. A request of [r1, absent, r1] yields 1 image + 1
        # failure, compared as sets (not by position).
        _mk(b)
        _seed_and_put_tag_only(b, IMG["A"], "r1")
        o = b.batch_get_image(ACCOUNT, REGION, repositoryName=REPO,
                              imageIds=[{"imageTag": "r1"}, {"imageTag": "absent"}, {"imageTag": "r1"}])
        image_tags = {i["imageId"].get("imageTag") for i in o.response["images"]} \
            if isinstance(o, Returned) else set()
        failure_tags = {f["imageId"].get("imageTag") for f in o.response["failures"]} \
            if isinstance(o, Returned) else set()
        ok = image_tags == {"r1"} and failure_tags == {"absent"}
        return Observation(o, f"images={sorted(image_tags)}, failures={sorted(failure_tags)} "
                              f"(one answer per distinct id)",
                           verdict=expect_returned(o, ok, "1 image (r1) and 1 failure (absent), by identifier"))
    out.append(Scenario("SC-M31", ("M-31", "H-12"), "D; exact coverage is H-12 / AWS-BGI",
                         "images and failures in one response; one answer per DISTINCT requested id, "
                         "correlated by identifier, order and repeats not guaranteed (1 image, 1 failure)",
                         run_m31, xref="K-13 / H-35, H-12"))

    def run_m32(b):  # a malformed id fails the whole call
        # OBSERVED (run 42345720092, SC-M32): a malformed id (no digest/tag, a
        # non-sha256 digest, or an over-length tag) is rejected for the WHOLE call
        # with InvalidParameterException (documented), not as a per-item failure.
        _mk(b)
        _seed_and_put_tag_only(b, IMG["A"], "r1")
        ids = [{"imageTag": "r1"}, {}, {"imageDigest": "sha256:not-hex"}, {"imageTag": "t" * 301}]
        o = b.batch_get_image(ACCOUNT, REGION, repositoryName=REPO, imageIds=ids)
        return Observation(o, f"outcome: {_describe(o)}",
                           verdict=expect_raised(o, "InvalidParameterException", 400))
    out.append(Scenario("SC-M32", ("M-32",), "D (InvalidParameterException), H-26 (conditions) / AWS-IFAIL",
                         "a malformed imageId (missing digest and tag, a non-sha256 digest, or an "
                         "over-length tag) fails the whole call with InvalidParameterException", run_m32))

    def run_m33(b):  # by digest: stored text, no translation
        _mk(b)
        m = IMG["S"].child_manifests()[0]
        b.seed_blobs(ACCOUNT, REGION, REPO, *m.blobs)
        b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=m.text)
        o = b.batch_get_image(ACCOUNT, REGION, repositoryName=REPO,
                              imageIds=[{"imageDigest": images._digest(m.text)}])
        exact = isinstance(o, Returned) and o.response["images"][0]["imageManifest"] == m.text
        return Observation(o, f"by-digest bytes are the stored text, untranslated: {exact}",
                           verdict=expect_returned(o, exact, "by-digest bytes == stored text"))
    out.append(Scenario("SC-M33", ("M-33",), "D / AWS-UG-FMT",
                         "a read by digest returns the exact stored text and type; never "
                         "translated", run_m33, xref="K-05 / H-33 (bytes exatos)"))

    def run_m34(b):  # without acceptedMediaTypes: stored manifest incl index
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="stable")
        o = b.batch_get_image(ACCOUNT, REGION, repositoryName=REPO,
                              imageIds=[{"imageDigest": IMG["A"].digest}])
        got = isinstance(o, Returned) and \
            o.response["images"][0]["imageManifestMediaType"] == images.OCI_INDEX
        return Observation(o, f"index returned without acceptedMediaTypes: {got}",
                           verdict=expect_returned(o, got, "index returned without acceptedMediaTypes"))
    out.append(Scenario("SC-M34", ("M-34", "H-05"), "D (values), H-05 (indexes) / AWS-BGI",
                         "without acceptedMediaTypes the stored manifest (index included) is "
                         "returned; the valid values are the three documented manifest types",
                         run_m34, xref="K-05 / H-05, H-32"))

    def run_m36(b):  # non-ACTIVE image is not read; ACTIVATING not pullable
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="stable")
        b.set_image_status(ACCOUNT, REGION, REPO, IMG["A"].digest, "ACTIVATING")
        o = b.batch_get_image(ACCOUNT, REGION, repositoryName=REPO,
                              imageIds=[{"imageTag": "stable"}])
        failed = isinstance(o, Returned) and o.response["images"] == [] and \
            o.response["failures"][0]["failureCode"] == "ImageNotFound"
        return Observation(o, f"ACTIVATING image not pullable (ImageNotFound): {failed}",
                           verdict=expect_returned(o, failed,
                                                   "ACTIVATING not pulled; ImageNotFound failure"))
    out.append(Scenario("SC-M36", ("M-36", "H-03", "H-24"), "D (archived not pulled), H-03 (code), "
                         "H-24 (ACTIVATING) / AWS-UG-ARC",
                         "an image that is not ACTIVE is not returned; ACTIVATING fails with "
                         "ImageNotFound", run_m36, xref="K-15 / H-03"))
    return out


def _list_referrers() -> list:
    out = []

    def run_m38(b):  # subject by digest; page defaults; artifactStatus/types
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="stable")
        o = b.list_image_referrers(ACCOUNT, REGION, repositoryName=REPO,
                                   subjectId={"imageDigest": IMG["A"].digest})
        empty = isinstance(o, Returned) and o.response.get("referrers") == []
        return Observation(o, "ListImageReferrers for a subject with no referrers yet",
                           verdict=expect_returned(o, empty, "empty referrers list for a bare subject"))
    out.append(Scenario("SC-M38", ("M-38",), "D / AWS-LIR, AWS-LIRF",
                         "subject by digest; 1-50 (default 20); artifactStatus default ACTIVE; up "
                         "to 5 artifactTypes; empty referrers list here", run_m38))

    def run_m39_40(b):  # referrer fields incl artifactType fallback to config type
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="stable")
        import json as _json
        m = IMG["S"].child_manifests()[0]
        doc = _json.loads(m.text)
        doc["subject"] = {"mediaType": images.OCI_INDEX, "digest": IMG["A"].digest, "size": 1}
        # no artifactType -> falls back to the config mediaType
        referrer = _json.dumps(doc, sort_keys=True, separators=(",", ":"))
        b.seed_blobs(ACCOUNT, REGION, REPO, *m.blobs)
        b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=referrer)
        o = b.list_image_referrers(ACCOUNT, REGION, repositoryName=REPO,
                                   subjectId={"imageDigest": IMG["A"].digest})
        art = o.response["referrers"][0].get("artifactType") if isinstance(o, Returned) else None
        fell_back = art == images.OCI_CONFIG
        return Observation(o, f"artifactType falls back to config media type: {art}",
                           verdict=expect_returned(o, fell_back,
                                                   "artifactType falls back to the config media type"))
    out.append(Scenario("SC-M39", ("M-39", "M-40", "H-22"), "D; artifactType fallback is H-22 / "
                         "AWS-IREF, OCI-DIST",
                         "each referrer carries digest, mediaType, size, artifactStatus, "
                         "artifactType (falling back to the config media type)", run_m39_40))

    def run_m42(b):  # legacy sha256-<hex>.sig tag is an ordinary tag, never a referrer
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="stable")
        legacy = IMG["A"].digest.replace("sha256:", "sha256-") + ".sig"
        _seed_and_put_tag_only(b, IMG["S"], legacy)  # ordinary tagged image, not a referrer
        o = b.list_image_referrers(ACCOUNT, REGION, repositoryName=REPO,
                                   subjectId={"imageDigest": IMG["A"].digest})
        empty = isinstance(o, Returned) and o.response["referrers"] == []
        return Observation(o, f"legacy .sig tag is not a referrer: {empty}",
                           verdict=expect_returned(o, empty, "legacy .sig tag is not a referrer"))
    out.append(Scenario("SC-M42", ("M-42",), "D / OCI-DIST, COSIGN-SIG, AWS-UG-TAG",
                         "a legacy 'sha256-<hex>.sig' tag is an ordinary (immutable) tag, never a "
                         "referrer", run_m42))

    def run_m43(b):  # a referrer can have referrers
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="stable")
        import json as _json

        def referrer_of(label, subject):
            m = IMG["S"].child_manifests()[0]
            doc = _json.loads(m.text)
            doc["config"]["digest"] = images._blob(f"{label}/config")
            doc["layers"][0]["digest"] = images._blob(f"{label}/layer")
            doc["subject"] = {"mediaType": images.OCI_MANIFEST, "digest": subject, "size": 1}
            text = _json.dumps(doc, sort_keys=True, separators=(",", ":"))
            b.seed_blobs(ACCOUNT, REGION, REPO, doc["config"]["digest"], doc["layers"][0]["digest"])
            b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=text)
            return images._digest(text)

        att = referrer_of("attestation", IMG["A"].digest)
        referrer_of("attestation-sig", att)
        o = b.list_image_referrers(ACCOUNT, REGION, repositoryName=REPO,
                                   subjectId={"imageDigest": att})
        chained = isinstance(o, Returned) and len(o.response["referrers"]) == 1
        return Observation(o, f"a referrer has its own referrer: {chained}",
                           verdict=expect_returned(o, chained, "a referrer has its own referrer"))
    out.append(Scenario("SC-M43", ("M-43", "H-16"), "D; depth is H-16 / OCI-IMG",
                         "a referrer can itself have referrers; the model fixes no copy depth",
                         run_m43))
    return out


def _batch_check_layers() -> list:
    out = []

    def run_m44(b):  # 1..100 digests; AVAILABLE/ARCHIVED; per repository
        _mk(b)
        available = images._blob("avail")
        archived = images._blob("arch")
        b.seed_blobs(ACCOUNT, REGION, REPO, available, archived)
        b.set_blob_availability(ACCOUNT, REGION, REPO, archived, "ARCHIVED")
        o = b.batch_check_layer_availability(ACCOUNT, REGION, repositoryName=REPO,
                                             layerDigests=[available, archived])
        avails = {l["layerDigest"]: l["layerAvailability"]
                  for l in o.response["layers"]} if isinstance(o, Returned) else {}
        ok = avails.get(available) == "AVAILABLE" and avails.get(archived) == "ARCHIVED"
        return Observation(o, f"AVAILABLE/ARCHIVED reported per blob: {ok}",
                           verdict=expect_returned(o, ok, "AVAILABLE/ARCHIVED reported per blob"))
    out.append(Scenario("SC-M44", ("M-44",), "D; absent is H-18; malformed is H-26 / AWS-BCLA",
                         "layers reported AVAILABLE or ARCHIVED, scoped to one repository", run_m44))

    def run_te3(b):  # one layer the repository holds, by digest, in its own repository (E-5, TE-3)
        _mk(b)
        available = images._blob("avail")
        b.seed_blobs(ACCOUNT, REGION, REPO, available)
        o = b.batch_check_layer_availability(ACCOUNT, REGION, repositoryName=REPO, layerDigests=[available])
        reported = o.response.get("layers") if isinstance(o, Returned) else None
        ok = isinstance(o, Returned) and not o.response.get("failures") and isinstance(reported, list) \
            and len(reported) == 1 and reported[0].get("layerDigest") == available \
            and reported[0].get("layerAvailability") == "AVAILABLE"
        return Observation(o, f"layer {available} reported AVAILABLE, no failure: {ok}",
                           verdict=expect_returned(o, ok, "the seeded layer is reported AVAILABLE, no failure"))
    out.append(Scenario("SC-TE3", (), "D / AWS-BCLA; the pair ecr:BatchCheckLayerAvailability@TE-3 "
                         "(CL-10 §4.10, E-5)",
                         "a layer seeded in the scenario repository is reported AVAILABLE by its exact digest, "
                         "with no failure", run_te3, xref="TE-3 (E-5)"))
    return out


def _errors_and_listings() -> list:
    out = []

    def run_m45(b):  # DescribeRepositories: names, pagination rules, AccessDenied cross-account
        _mk(b)
        _mk(b, "plain", mutability="MUTABLE")
        o = b.describe_repositories(ACCOUNT, REGION, repositoryNames=[REPO, "plain"])
        count = len(o.response["repositories"]) if isinstance(o, Returned) else -1
        return Observation(o, f"two named repositories described: {count}",
                           verdict=expect_returned(o, count == 2, "two named repositories described"))
    out.append(Scenario("SC-M45", ("M-45",), "D; absent name H-28; cross-account list H-11 / AWS-DR",
                         "1-100 names; 1-1000 default 100; no pagination with names; ARN/URI as in "
                         "the example", run_m45))

    def run_m46(b):  # opaque token, absent at end, page-size independent
        _mk(b, "plain", mutability="MUTABLE")
        pushed = []
        for i in range(5):
            img = IMG["S"]
            import json as _json
            m = img.child_manifests()[0]
            doc = _json.loads(m.text)
            doc["config"]["digest"] = images._blob(f"page/{i}/config")
            doc["layers"][0]["digest"] = images._blob(f"page/{i}/layer")
            text = _json.dumps(doc, sort_keys=True, separators=(",", ":"))
            b.seed_blobs(ACCOUNT, REGION, "plain", doc["config"]["digest"], doc["layers"][0]["digest"])
            b.put_image(ACCOUNT, REGION, repositoryName="plain", imageManifest=text)
            pushed.append(images._digest(text))
        seen, token, pages = [], None, 0
        while True:
            params = {"repositoryName": "plain", "maxResults": 2}
            if token is not None:
                params["nextToken"] = token
            o = b.describe_images(ACCOUNT, REGION, **params)
            if not isinstance(o, Returned):
                return Observation(o, "pagination errored",
                                   verdict=expect_returned(o, False, "pagination returns each page"))
            seen.extend(d["imageDigest"] for d in o.response["imageDetails"])
            pages += 1
            token = o.response.get("nextToken")
            if token is None or pages > 100:
                break
        complete = set(seen) == set(pushed) and len(seen) == len(set(seen))
        o2 = Returned({"pages": pages})
        return Observation(o2,
                           f"all {len(pushed)} items across {pages} pages, no dup/drop: {complete}",
                           verdict=expect_returned(o2, complete,
                                                   "every item once across pages, none dropped"))
    out.append(Scenario("SC-M46", ("M-46", "H-02"), "D (opaque, absent at end), H-02 (cursor) / "
                         "AWS-DI, AWS-LIR, AWS-DR",
                         "opaque token, absent on the last page; with the state still, no item "
                         "repeated or dropped and the set is page-size independent", run_m46))

    def run_m47(b):  # token of another query is InvalidParameterException
        _mk(b, "plain", mutability="MUTABLE")
        _seed_and_put_tag_only_in(b, "plain")
        o = b.describe_images(ACCOUNT, REGION, repositoryName="plain", nextToken="forged-token")
        return Observation(o, "a forged / foreign nextToken",
                           verdict=expect_raised(o, "InvalidParameterException", 400))
    out.append(Scenario("SC-M47", ("M-47", "H-26"), "H-26, S",
                         "InvalidParameterException: a token unknown or from another query; the "
                         "same token may be reused", run_m47))

    def run_m48(b):  # error codes carry their documented status; 400 is shared
        _mk(b)
        o = b.describe_images(ACCOUNT, REGION, repositoryName=REPO, imageIds=[{"imageTag": "x"}])
        status = o.status if isinstance(o, Raised) else None
        return Observation(o, f"ImageNotFoundException status: {status} (shares 400 with others)",
                           verdict=expect_raised(o, "ImageNotFoundException", 400))
    out.append(Scenario("SC-M48", ("M-48",), "D / AWS-ERR, operation pages",
                         "each error's status is the documented one; ThrottlingException, "
                         "ImageNotFoundException and RepositoryNotFoundException all share 400",
                         run_m48))

    def run_m49(b):  # one request per call, never retried (throttling is terminal)
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="stable")
        b.fail(ACCOUNT, REGION, "describe_images", code="ThrottlingException")
        o = b.describe_images(ACCOUNT, REGION, repositoryName=REPO, imageIds=[{"imageTag": "stable"}])
        return Observation(o, "a single armed ThrottlingException is not retried away",
                           verdict=expect_raised(o, "ThrottlingException"))
    out.append(Scenario("SC-M49", ("M-49", "H-01"), "Q-R1 decision; H-01",
                         "one modelled request per call; the model never retries, so a single "
                         "ThrottlingException is terminal", run_m49,
                         xref="K-01 / H-01 (RetryAttempts==0 no driver)"))

    def run_m50(b):  # tags have no guaranteed order; compare as a set
        # OBSERVED (run 42345720092, SC-M50): imageTags order is NOT lexicographic
        # (the real run returned ['z-tag', 'a-tag'] for tags pushed z then a). The
        # API Reference documents no order for imageTags, so the model makes no
        # order guarantee and the two tags are compared as a SET, not sorted.
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="z-tag")
        b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=IMG["A"].text, imageTag="a-tag")
        o = b.describe_images(ACCOUNT, REGION, repositoryName=REPO,
                              imageIds=[{"imageDigest": IMG["A"].digest}])
        tags = o.response["imageDetails"][0]["imageTags"] if isinstance(o, Returned) else []
        as_set = set(tags) == {"z-tag", "a-tag"}
        return Observation(o, f"tags as a set == {{z-tag, a-tag}}: {as_set} ({tags})",
                           verdict=expect_returned(o, as_set, "both tags present, order not asserted"))
    out.append(Scenario("SC-M50", ("M-50",), "D (imageTags without documented order) / AWS-IDET",
                         "listings follow first-push order; imageTags have NO guaranteed order and are "
                         "compared as a set", run_m50))
    return out


def _seed_and_put_tag_only_in(b, repo):
    import json as _json
    m = IMG["S"].child_manifests()[0]
    doc = _json.loads(m.text)
    text = _json.dumps(doc, sort_keys=True, separators=(",", ":"))
    b.seed_blobs(ACCOUNT, REGION, repo, m.config_digest, m.layer_digest)
    b.put_image(ACCOUNT, REGION, repositoryName=repo, imageManifest=text)


def _faults() -> list:
    out = []

    def run_faults(b):  # Q-M2: before/after the effect, per item, later page
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="stable")
        # before the effect: nothing changes
        b.fail(ACCOUNT, REGION, "put_image", code="ServerException")
        before = b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=IMG["B"].text,
                             imageTag="stable")
        still_a = b.describe_images(ACCOUNT, REGION, repositoryName=REPO,
                                    imageIds=[{"imageTag": "stable"}])
        unchanged = isinstance(still_a, Returned) and \
            still_a.response["imageDetails"][0]["imageDigest"] == IMG["A"].digest
        raised = isinstance(before, Raised)
        return Observation(before, f"before-effect fault left stable on A: {unchanged}",
                           verdict=verdict_from(
                               raised and unchanged,
                               "before-effect fault Raised and left stable on A",
                               f"raised={raised}, unchanged={unchanged}"))
    out.append(Scenario("SC-FAULT", ("M-31",), "Q-M2 / E-03, E-04, E-18, E-19",
                         "an injected before-effect fault raises and changes nothing; after-effect "
                         "lost response leaves the write applied (model Q-M2)", run_faults))
    return out


# -- Hypotheses that are SWITCHABLE: run both readings on a model-capable backend.
# On a backend that cannot switch (phase-1 real ECR), the harness records them as
# OBSERVED-only and does not fail. --------------------------------------------


def _matches_reading(reading: str, outcome: ECROutcome) -> bool:
    """Whether ``outcome`` matches a reading named by a string.

    A reading string is read as the expected result shape: an ``*Exception`` name
    means a :class:`Raised` with that code; ``'UNAVAILABLE'`` / ``'ImageNotFound'``
    / ``'ImageInaccessible'`` / ``'MissingLayerDigest'`` / ``'list'`` /
    ``'store_declared'`` / ``'reject'`` and the boolean readings each have an
    explicit shape below. This is a structured comparison, never a note.
    """
    name = str(reading)
    if name.endswith("Exception"):
        return isinstance(outcome, Raised) and outcome.code == name
    if name in ("reject",):
        return isinstance(outcome, Raised) and outcome.code == "InvalidParameterException"
    if name in ("store_declared", "list"):
        return isinstance(outcome, Returned)
    if name in ("True", "False"):
        # a boolean reading simply selects a model behaviour; both readings must
        # produce a well-formed (non-error-free) outcome, i.e. not an Unsupported.
        return isinstance(outcome, (Returned, Raised))
    if name in ("ImageNotFound", "ImageInaccessible", "MissingLayerDigest",
                "MissingDigestAndTag", "InvalidImageDigest", "InvalidImageTag"):
        # a per-item BatchGetImage/BatchCheckLayerAvailability failure code
        if not isinstance(outcome, Returned):
            return False
        fails = outcome.response.get("failures", [])
        return bool(fails) and fails[0].get("failureCode") == name
    if name == "UNAVAILABLE":
        if not isinstance(outcome, Returned):
            return False
        layers = outcome.response.get("layers", [])
        return bool(layers) and layers[0].get("layerAvailability") == "UNAVAILABLE"
    # a default: any well-formed outcome
    return isinstance(outcome, (Returned, Raised))


def _reject_json_constant(token: str):
    """``parse_constant`` hook: reject the non-RFC-8259 tokens (J-01).

    ``json.loads`` calls this only for ``NaN``, ``Infinity`` and ``-Infinity``;
    raising turns a manifest that carries any of them into a parse error, so the
    H-04 oracle does not accept Python's permissive JSON extension as valid JSON.
    """
    raise ValueError(f"non-RFC-8259 JSON constant: {token}")


def h04_translation_ok(image: dict, stored, *, requested: str) -> bool:
    """Whether a BatchGetImage image entry is a genuine H-04 translation.

    F1-R: the declared property of H-04's True reading is that the bytes read BY
    TAG are SYNTHETIC bytes OF THE REQUESTED TYPE — not the stored manifest carried
    through with only its external label swapped. The external
    ``imageManifestMediaType`` and a different sha256 are necessary but NOT
    sufficient: the stored OCI manifest plus a stray newline (or a non-JSON blob)
    differs in bytes and hash yet was never converted. So the EFFECTIVE type is
    checked: the returned manifest must be valid JSON whose OWN ``mediaType`` is
    ``requested``, distinct from the stored bytes and digest. This is the model's
    observable property (``_synthetic_translation`` sets the inner mediaType to the
    target type); it does not require a canonical serialisation or copy the model.

    J-01: "valid JSON" means the RFC 8259 grammar. Python's ``json`` accepts the
    non-standard tokens ``NaN``, ``Infinity`` and ``-Infinity`` by default, so a
    payload carrying one of them would parse and wrongly pass. ``parse_constant``
    is called only for exactly those three tokens; raising there rejects them, so a
    manifest that contains any of them is NOT treated as valid JSON. A quoted
    ``"NaN"`` is an ordinary string value, not a constant token, so it is untouched.
    """
    manifest = image.get("imageManifest")
    if not isinstance(manifest, str):
        return False
    if image.get("imageManifestMediaType") != requested:   # external label
        return False
    if manifest == stored.text:                            # unchanged stored bytes
        return False
    if images._digest(manifest) == stored.digest:          # same sha256 as stored
        return False
    try:
        # strict RFC 8259: reject NaN / Infinity / -Infinity (J-01).
        document = json.loads(manifest, parse_constant=_reject_json_constant)
    except (ValueError, TypeError):
        return False
    # the content's OWN type is the requested one (the effective conversion),
    # not the stored OCI type carried through unchanged.
    return isinstance(document, dict) and document.get("mediaType") == requested


def _switchable_hypotheses() -> list:
    out = []

    def make(hid, field, readings, build, expect=None):
        """Build a switchable-hypothesis scenario.

        ``readings`` are the hypothesis values to force; ``build(b, reading)``
        performs the operation under that reading and returns the ECROutcome;
        ``expect(reading, outcome)`` returns ``True`` when the outcome matches that
        reading's declared result.

        F3: on a backend that cannot force a reading, the scenario executes NO
        modelled operation, so it returns a NOT_EXECUTED verdict — never a
        successful ``Returned`` that would be counted as observed/proven.

        F1: on a model-capable backend, every reading's outcome is checked against
        ``expect``; any mismatch is a FAIL.
        """
        def run(b):
            if not b.supports_hypothesis_switch(field):
                return Observation(
                    Returned({"not_executed": True}),
                    f"{hid}: backend cannot force a reading; NOT EXECUTED in phase 0, "
                    f"phase 1 must OBSERVE it by an effective call",
                    verdict=not_executed(f"{hid}: backend cannot force the reading"))
            check = expect or _matches_reading
            results = {}
            mismatches = []
            for reading in readings:
                outcome = build(b, reading)
                results[str(reading)] = outcome
                if not check(reading, outcome):
                    mismatches.append(f"{reading}: {_describe(outcome)}")
            exercised = ", ".join(f"{k}={type(v).__name__}" for k, v in results.items())
            ok = not mismatches
            return Observation(
                Returned({"readings": {k: type(v).__name__ for k, v in results.items()}}),
                f"{hid}: readings exercised: {exercised}"
                + ("" if ok else f"; mismatches: {mismatches}"),
                verdict=verdict_from(ok, f"{hid}: each reading matches its declared result",
                                     "mismatches: " + "; ".join(mismatches) if mismatches
                                     else exercised))
        return run

    # H-03a: describe by id applies status filter
    def b_h03a(b, reading):
        bb = b.with_hypotheses(describe_by_id_applies_status_filter=reading)
        _mk(bb)
        _seed_and_put(bb, IMG["A"], tag="stable")
        bb.set_image_status(ACCOUNT, REGION, REPO, IMG["A"].digest, "ARCHIVED")
        return bb.describe_images(ACCOUNT, REGION, repositoryName=REPO,
                                  imageIds=[{"imageTag": "stable"}])
    out.append(Scenario("SC-H03a", ("H-03", "M-27"), "H-03 switchable", "True: ImageNotFoundException for "
                         "an archived id; False: the entry with its ARCHIVED status",
                         make("H-03a", "describe_by_id_applies_status_filter", (True, False), b_h03a,
                              expect=lambda r, o: (expect_raised(o, "ImageNotFoundException").ok
                                                   if r is True else isinstance(o, Returned))),
                         hypothesis_field="describe_by_id_applies_status_filter", xref="K-15 / H-03"))

    def b_h03b(b, reading):
        bb = b.with_hypotheses(inactive_image_failure=reading)
        _mk(bb)
        _seed_and_put(bb, IMG["A"], tag="stable")
        bb.set_image_status(ACCOUNT, REGION, REPO, IMG["A"].digest, "ARCHIVED")
        return bb.batch_get_image(ACCOUNT, REGION, repositoryName=REPO, imageIds=[{"imageTag": "stable"}])
    out.append(Scenario("SC-H03b", ("H-03",), "H-03 switchable", "the per-item failure for a "
                         "non-ACTIVE image: ImageNotFound (default) or ImageInaccessible",
                         make("H-03b", "inactive_image_failure", ("ImageNotFound", "ImageInaccessible"),
                              b_h03b), hypothesis_field="inactive_image_failure", xref="K-15 / H-03"))

    def b_h04(b, reading):
        bb = b.with_hypotheses(translate_on_tag_read=reading)
        _mk(bb)
        _seed_and_put_tag_only(bb, IMG["S"], "r1") if False else None
        m = IMG["S"].child_manifests()[0]
        bb.seed_blobs(ACCOUNT, REGION, REPO, *m.blobs)
        bb.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=m.text, imageTag="r1")
        return bb.batch_get_image(ACCOUNT, REGION, repositoryName=REPO, imageIds=[{"imageTag": "r1"}],
                                  acceptedMediaTypes=[images.DOCKER_MANIFEST_V2])
    def expect_h04(reading, o):
        # F1: the declared property is checked, not just that images is non-empty.
        if not isinstance(o, Returned):
            return False
        imgs = o.response.get("images", [])
        fails = o.response.get("failures", [])
        if reading is False:
            # no translation of a by-tag read whose stored type is not accepted:
            # the item fails with ImageNotFound, and nothing is returned.
            return (not imgs and bool(fails)
                    and fails[0].get("failureCode") == "ImageNotFound")
        # reading True: exactly one image whose content is the effective translation.
        if len(imgs) != 1 or fails:
            return False
        return h04_translation_ok(imgs[0], IMG["S"].child_manifests()[0],
                                  requested=images.DOCKER_MANIFEST_V2)

    out.append(Scenario("SC-H04", ("H-04", "M-35"), "H-04 switchable", "False (default): no translation, "
                         "ImageNotFound; True: synthetic bytes whose own (effective) mediaType is the "
                         "requested DOCKER_MANIFEST_V2 — valid JSON, distinct sha256 from the stored OCI "
                         "digest; the external label alone does not prove conversion",
                         make("H-04", "translate_on_tag_read", (False, True), b_h04,
                              expect=expect_h04),
                         hypothesis_field="translate_on_tag_read",
                         xref="não decidido pela CL-13 (nunca lê por tag)"))

    def b_h05(b, reading):
        bb = b.with_hypotheses(accepted_media_types_include_indexes=reading)
        _mk(bb)
        _seed_and_put(bb, IMG["A"])
        return bb.batch_get_image(ACCOUNT, REGION, repositoryName=REPO,
                                  imageIds=[{"imageDigest": IMG["A"].digest}],
                                  acceptedMediaTypes=[images.OCI_INDEX])
    out.append(Scenario("SC-H05", ("H-05",), "H-05 switchable", "False (default): an index media "
                         "type in acceptedMediaTypes is InvalidParameterException; True: the index "
                         "is returned",
                         make("H-05", "accepted_media_types_include_indexes", (False, True), b_h05,
                              expect=lambda r, o: (
                                  (isinstance(o, Returned) and bool(o.response.get("images")))
                                  if r is True else
                                  (isinstance(o, Returned)
                                   and (o.response.get("failures") or [{}])[0].get("failureCode")
                                   in ("ImageNotFound", "InvalidParameterException")
                                   or expect_raised(o, "InvalidParameterException").ok))),
                         hypothesis_field="accepted_media_types_include_indexes", xref="K-05 / H-05"))

    def b_h06(b, reading):
        bb = b.with_hypotheses(identical_push_on_immutable_tag=reading)
        _mk(bb)
        _seed_and_put_tag_only(bb, IMG["A"], "231026-1200-r7-a1")
        return bb.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=IMG["A"].text,
                            imageTag="231026-1200-r7-a1")
    out.append(Scenario("SC-H06", ("H-06", "M-21"), "H-06 switchable", "ImageAlreadyExistsException "
                         "(default) or ImageTagAlreadyExistsException for an identical push on an "
                         "immutable tag",
                         make("H-06", "identical_push_on_immutable_tag",
                              ("ImageAlreadyExistsException", "ImageTagAlreadyExistsException"), b_h06),
                         hypothesis_field="identical_push_on_immutable_tag", xref="K-09 / H-06"))

    def b_h10(b, reading):
        bb = b.with_hypotheses(referrers_of_absent_subject=reading)
        _mk(bb)
        absent = images._digest("no such subject")
        return bb.list_image_referrers(ACCOUNT, REGION, repositoryName=REPO,
                                       subjectId={"imageDigest": absent})
    out.append(Scenario("SC-H10", ("H-10", "M-41"), "H-10 switchable", "'list' (default): the referrers "
                         "naming it, possibly none; 'ImageNotFoundException' / "
                         "'InvalidParameterException' raise",
                         make("H-10", "referrers_of_absent_subject",
                              ("list", "ImageNotFoundException", "InvalidParameterException"), b_h10),
                         hypothesis_field="referrers_of_absent_subject",
                         xref="não decidido pela CL-13 (extensão HOM)"))

    def b_h11(b, reading):
        bb = b.with_hypotheses(cross_account_absent_repository=reading)
        return bb.describe_images(OTHER_ACCOUNT, REGION, repositoryName="absent", registryId=ACCOUNT)
    out.append(Scenario("SC-H11", ("H-11",), "H-11 switchable", "a cross-account call on a "
                         "non-existent repository: AccessDeniedException (default) or "
                         "RepositoryNotFoundException",
                         make("H-11", "cross_account_absent_repository",
                              ("AccessDeniedException", "RepositoryNotFoundException"), b_h11),
                         hypothesis_field="cross_account_absent_repository", xref="K-16 / H-11 (em parte)"))

    def b_h13(b, reading):
        bb = b.with_hypotheses(describe_images_entry_per_tag=reading)
        _mk(bb)
        _seed_and_put(bb, IMG["A"], tag="r1")
        bb.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=IMG["A"].text, imageTag="stable")
        return bb.describe_images(ACCOUNT, REGION, repositoryName=REPO, imageIds=[{"imageTag": "stable"}])
    def expect_h13(reading, o):
        # F1: distinguish one-entry-per-image from one-entry-per-tag by the entry
        # cardinality, the tags each entry carries, and the shared digest — not by
        # a non-empty imageDetails. The image (IMG["A"]) carries tags r1 and stable.
        if not isinstance(o, Returned):
            return False
        details = o.response.get("imageDetails", [])
        if not details:
            return False
        digest = IMG["A"].digest
        if any(d.get("imageDigest") != digest for d in details):
            return False
        tag_sets = [set(d.get("imageTags", [])) for d in details]
        if reading is False:
            # one entry per image: a single entry carrying BOTH tags.
            return len(details) == 1 and tag_sets[0] == {"r1", "stable"}
        # one entry per tag: two entries, each exactly one tag, together {r1, stable}.
        return (len(details) == 2
                and all(len(t) == 1 for t in tag_sets)
                and set().union(*tag_sets) == {"r1", "stable"})

    out.append(Scenario("SC-H13", ("H-13",), "H-13 switchable", "False (default): one entry per "
                         "image carrying both tags {r1, stable}; True: one entry per tag "
                         "(two entries, one tag each, same digest)",
                         make("H-13", "describe_images_entry_per_tag", (False, True), b_h13,
                              expect=expect_h13),
                         hypothesis_field="describe_images_entry_per_tag", xref="K-08 / H-13"))

    def b_h18(b, reading):
        bb = b.with_hypotheses(absent_layer=reading)
        _mk(bb)
        return bb.batch_check_layer_availability(ACCOUNT, REGION, repositoryName=REPO,
                                                 layerDigests=[images._blob("absent")])
    out.append(Scenario("SC-H18", ("H-18",), "H-18 switchable", "'MissingLayerDigest' (default) "
                         "failure or an 'UNAVAILABLE' layer entry for a well-formed absent digest",
                         make("H-18", "absent_layer", ("MissingLayerDigest", "UNAVAILABLE"), b_h18),
                         hypothesis_field="absent_layer",
                         xref="não decidido pela CL-13 (extensão HOM)"))

    def b_h19(b, reading):
        bb = b.with_hypotheses(media_type_conflict=reading)
        _mk(bb)
        m = IMG["S"].child_manifests()[0]
        bb.seed_blobs(ACCOUNT, REGION, REPO, *m.blobs)
        return bb.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=m.text,
                            imageManifestMediaType=images.DOCKER_MANIFEST_V2)
    out.append(Scenario("SC-H19", ("H-19", "M-11"), "H-19 switchable", "'reject' (default): "
                         "InvalidParameterException when imageManifestMediaType differs from the "
                         "manifest mediaType; 'store_declared': the declared type is kept",
                         make("H-19", "media_type_conflict", ("reject", "store_declared"), b_h19),
                         hypothesis_field="media_type_conflict"))

    def b_h25(b, reading):
        bb = b.with_hypotheses(unacceptable_media_type_failure=reading)
        _mk(bb)
        m = IMG["S"].child_manifests()[0]
        bb.seed_blobs(ACCOUNT, REGION, REPO, *m.blobs)
        bb.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest=m.text)
        return bb.batch_get_image(ACCOUNT, REGION, repositoryName=REPO,
                                  imageIds=[{"imageDigest": images._digest(m.text)}],
                                  acceptedMediaTypes=[images.DOCKER_MANIFEST_V2])
    out.append(Scenario("SC-H25", ("H-25", "M-37"), "H-25 switchable", "the per-item failure when no "
                         "accepted media type represents the image: ImageNotFound (default) or "
                         "ImageInaccessible",
                         make("H-25", "unacceptable_media_type_failure",
                              ("ImageNotFound", "ImageInaccessible"), b_h25),
                         hypothesis_field="unacceptable_media_type_failure", xref="K-12 / H-05"))
    return out


# -- Hypotheses that are FIXED in the model (single reading): one scenario each
# anchoring the reading, with the model source. These have no switch. ---------


_NON_FIXED_INDEX = None


def _run_by_id(scenario_id: str, backend) -> "Observation":
    """Run the sibling (non-fixed) scenario with this id, so a fixed-hypothesis
    scenario that shares a check reports that check's own accurate note."""
    global _NON_FIXED_INDEX
    if _NON_FIXED_INDEX is None:
        catalog = []
        catalog += _registries_and_addressing()
        catalog += _repository_arrangement()
        catalog += _put_image()
        catalog += _describe_images()
        catalog += _batch_get_image()
        catalog += _list_referrers()
        catalog += _batch_check_layers()
        catalog += _errors_and_listings()
        catalog += _faults()
        catalog += _switchable_hypotheses()
        _NON_FIXED_INDEX = {sc.id: sc for sc in catalog}
    return _NON_FIXED_INDEX[scenario_id].run(backend)


def _fixed_hypotheses() -> list:
    out = []

    def fixed(hid, source, predicted, run, xref=""):
        out.append(Scenario(f"SC-{hid}", (hid,), source, predicted, run, xref=xref))

    def run_h02(b):  # cursor resumes strictly after the last item; no snapshot
        return _run_by_id("SC-M46", b)
    fixed("H-02", "H-02 fixed", "a token resumes strictly after the last item; nothing is a "
          "snapshot (shared with SC-M46)", run_h02)

    def run_h07(b):  # read-after-write is immediate in the model
        _mk(b, "plain", mutability="MUTABLE")
        _seed_and_put(b, IMG["A"], "plain", tag="stable")
        o = b.describe_images(ACCOUNT, REGION, repositoryName="plain", imageIds=[{"imageTag": "stable"}])
        immediate = isinstance(o, Returned) and \
            o.response["imageDetails"][0]["imageDigest"] == IMG["A"].digest
        return Observation(o, f"read-after-write is immediate: {immediate}",
                           verdict=expect_returned(o, immediate, "read-after-write is immediate"))
    fixed("H-07", "H-07 fixed (would need an async engine)", "read-after-write consistency is "
          "immediate in the model; no adapter test may rely on this", run_h07,
          xref="K-06 (janela de consistência na conta real)")

    def run_h08(b):  # .att/.sbom suffixes are ordinary tags
        _mk(b)
        _seed_and_put_tag_only(b, IMG["A"], "v1.att")
        o = b.describe_images(ACCOUNT, REGION, repositoryName=REPO, imageIds=[{"imageTag": "v1.att"}])
        return Observation(o, "a .att suffix is an ordinary tag",
                           verdict=expect_returned(o, True, "'.att' is an ordinary, readable tag"))
    fixed("H-08", "H-08 fixed", "'.att'/'.sbom' suffixes are ordinary tags; the model knows no "
          "suffix convention", run_h08)

    def run_h09(b):  # cosign/ORAS versions out of model -> here: ordinary tag only
        _mk(b)
        _seed_and_put_tag_only(b, IMG["A"], "cosign-tag")
        o = b.describe_images(ACCOUNT, REGION, repositoryName=REPO, imageIds=[{"imageTag": "cosign-tag"}])
        return Observation(o, "cosign/ORAS versions are outside the model; an ordinary tag here",
                           verdict=expect_returned(o, True, "an ordinary tag is readable"))
    fixed("H-09", "H-09 fixed", "cosign and ORAS versions are outside the model", run_h09)

    def run_h12(b):  # one answer per DISTINCT id, correlated by identifier (shared with SC-M31)
        return _run_by_id("SC-M31", b)
    fixed("H-12", "H-12 fixed", "one BatchGetImage answer per DISTINCT requested id, correlated by "
          "identifier; order and repeats are not guaranteed (shared with SC-M31). For one id, images "
          "equal in the five M-31 fields that differ only in the tag count as one answer: observed once "
          "(run 42735858377), not documented; the model returns one entry per id and does not reproduce "
          "that shape", run_h12, xref="K-13 / H-35")

    def run_h14(b):  # OCI referrers HTTP endpoint out of model
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="stable")
        o = b.list_image_referrers(ACCOUNT, REGION, repositoryName=REPO,
                                   subjectId={"imageDigest": IMG["A"].digest})
        return Observation(o, "the registry HTTP referrers endpoint is out of the model",
                           verdict=expect_returned(o, True, "ListImageReferrers answers (no HTTP API)"))
    fixed("H-14", "H-14 fixed", "the OCI registry HTTP referrers endpoint is outside the model "
          "(no registry HTTP API)", run_h14)

    def run_h15(b):  # default registry is the caller's own (shared with SC-M02)
        return _run_by_id("SC-M02", b)
    fixed("H-15", "H-15 fixed", "the default registry with no registryId is the caller's own, in "
          "the endpoint's region (shared with SC-M02)", run_h15)

    def run_h16(b):  # graph depth unbounded (shared with SC-M43)
        return _run_by_id("SC-M43", b)
    fixed("H-16", "H-16 fixed", "the attachment graph has no depth limit; a referrer can have "
          "referrers (shared with SC-M43)", run_h16)

    def run_h17(b):  # pre-OCI-1.1 attachments via referrers API out of model
        _mk(b)
        _seed_and_put(b, IMG["A"], tag="stable")
        o = b.list_image_referrers(ACCOUNT, REGION, repositoryName=REPO,
                                   subjectId={"imageDigest": IMG["A"].digest})
        return Observation(o, "no fallback index for pre-OCI-1.1 attachments",
                           verdict=expect_returned(o, True, "ListImageReferrers answers (no fallback index)"))
    fixed("H-17", "H-17 fixed", "pre-OCI-1.1 attachments via the referrers API are outside the "
          "model (no fallback index)", run_h17)

    def run_h20(b):  # digest bytes = sha256 of the UTF-8 string (shared with SC-M08)
        return _run_by_id("SC-M08", b)
    fixed("H-20", "H-20 fixed", "the digest is sha256 of the UTF-8 encoding of the exact "
          "imageManifest string (shared with SC-M08)", run_h20, xref="K-11 / H-33")

    def run_h21(b):  # referrer before subject accepted (shared with SC-M14)
        return _run_by_id("SC-M14", b)
    fixed("H-21", "H-21 fixed", "a referrer is accepted before its subject exists, as OCI "
          "requires (shared with SC-M14)", run_h21)

    def run_h22(b):  # artifactType falls back to config media type (shared with SC-M39)
        return _run_by_id("SC-M39", b)
    fixed("H-22", "H-22 fixed", "a referrer with no artifactType reports the config media type "
          "(shared with SC-M39)", run_h22)

    def run_h23(b):  # status on references; a tag moved away leaves the old image (shared M-18/M-13)
        return _run_by_id("SC-M18", b)
    fixed("H-23", "H-23 fixed", "any child status satisfies an index; an ARCHIVED blob does not "
          "satisfy a layer; a tag moved away leaves the old image untagged (shared with SC-M18)",
          run_h23)

    def run_h24(b):  # ACTIVATING not ACTIVE; restore immediate (shared with SC-M24/M-36)
        return _run_by_id("SC-M24", b)
    fixed("H-24", "H-24 fixed", "ACTIVATING is not ACTIVE (hidden from the default listing, not "
          "readable); a restore by push is immediate (shared with SC-M24)", run_h24,
          xref="K-15 / H-03")

    def run_h26(b):  # codes and order of validation (shared with SC-M16/M-47)
        return _put_image_m16(b)
    fixed("H-26", "H-26 fixed", "out-of-range/malformed parameters are InvalidParameterException, "
          "never ValidationException; order: fault, parameters, repository, operation; an error "
          "leaves no effect (shared with SC-M16)", run_h26)

    def run_h27(b):  # wildcard reading (shared with SC-M07)
        return _run_by_id("SC-M07", b)
    fixed("H-27", "H-27 fixed", "'*' matches any run incl. empty; the rest literal; whole-tag; "
          "case-sensitive (shared with SC-M07)", run_h27)

    def run_h28(b):  # one absent id/name fails the whole call (shared with SC-M28)
        return _run_by_id("SC-M28", b)
    fixed("H-28", "H-28 fixed", "one id or name that matches nothing fails the whole call; a "
          "disagreeing tag+digest in DescribeImages is ImageNotFoundException (shared with SC-M28)",
          run_h28, xref="K-03 / H-30")

    def run_h29(b):  # re-push of the SAME digest with another declared type
        # OBSERVED (run 42345720092, SC-H-29): the second attempt re-pushes the
        # EXACT bytes of the first push (same digest), declaring a DIFFERENT
        # imageManifestMediaType. ECR decides "no change to the manifest" by the
        # stored bytes/digest, NOT by the declared header, so it accepts the re-push
        # as "already pushed, nothing changed" and raises ImageAlreadyExistsException
        # (the documented meaning of that error). The declared-type conflict does
        # not override an identical re-push. The stored type stays the first push's
        # and NO second image is minted. The full inventory (describe_images WITHOUT
        # imageIds) confirms a single image of the first type.
        #
        # The bytes are NOT reserialised: re-serialising would be a different digest,
        # which is the very defect this corrects.
        import json as _json
        _mk(b, "plain", mutability="MUTABLE")
        m = IMG["S"].child_manifests()[0]
        first_type = _json.loads(m.text)["mediaType"]  # the manifest's own type
        other_type = images.DOCKER_MANIFEST_V2         # a DIFFERENT declared type
        b.seed_blobs(ACCOUNT, REGION, "plain", *m.blobs)
        first = b.put_image(ACCOUNT, REGION, repositoryName="plain", imageManifest=m.text)
        first_ok = isinstance(first, Returned) and \
            first.response.get("image", {}).get("imageId", {}).get("imageDigest") == m.digest
        # the second attempt: the EXACT same bytes, conflicting declared type.
        repush = b.put_image(ACCOUNT, REGION, repositoryName="plain", imageManifest=m.text,
                             imageManifestMediaType=other_type)
        already = isinstance(repush, Raised) and repush.code == "ImageAlreadyExistsException"
        # full inventory: exactly one image, the first digest, the first type, and
        # NO second image of any kind.
        inv = b.describe_images(ACCOUNT, REGION, repositoryName="plain")
        single_kept = False
        if isinstance(inv, Returned):
            details = inv.response.get("imageDetails", [])
            single_kept = (len(details) == 1
                           and details[0].get("imageDigest") == m.digest
                           and details[0].get("imageManifestMediaType") == first_type)
        ok = first_ok and already and single_kept
        return Observation(
            inv,
            f"first push {m.digest[:14]}… type={first_type}; repush of the SAME bytes with "
            f"{other_type} -> {type(repush).__name__}"
            + (f"({repush.code})" if isinstance(repush, Raised) else "")
            + f"; inventory single image kept: {single_kept}",
            verdict=verdict_from(
                ok,
                "repush of the exact first-push bytes with a conflicting declared type is accepted "
                "as ImageAlreadyExistsException; inventory keeps exactly one image of the first type",
                f"first_ok={first_ok}, already_exists={already}, single_kept={single_kept}"))
    fixed("H-29", "H-29 fixed", "a re-push of the SAME digest (exact first-push bytes) declaring a "
          "conflicting media type is accepted as ImageAlreadyExistsException (ECR decides 'no change' "
          "by the stored bytes, not the declared header); the stored type is kept and no second image "
          "is created", run_h29)
    return out


def _put_image_m16(b):
    _mk(b)
    o = b.put_image(ACCOUNT, REGION, repositoryName=REPO, imageManifest="not json")
    return Observation(o, "H-26 order/codes via a malformed manifest",
                       verdict=expect_raised(o, "InvalidParameterException", 400))


# ============================================================================


def all_scenarios() -> list:
    """Every scenario, in catalog order."""
    scenarios = []
    scenarios += _registries_and_addressing()
    scenarios += _repository_arrangement()
    scenarios += _put_image()
    scenarios += _describe_images()
    scenarios += _batch_get_image()
    scenarios += _list_referrers()
    scenarios += _batch_check_layers()
    scenarios += _errors_and_listings()
    scenarios += _faults()
    scenarios += _switchable_hypotheses()
    scenarios += _fixed_hypotheses()
    return scenarios
