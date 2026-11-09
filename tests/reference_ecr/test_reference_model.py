"""Independent tests for the TEST-ONLY ECR reference model (KI-07).

The tests drive only the public surface: the six ECR operations of ``ECRClient``
and the test-only arrangement of ``FakeRegistry`` and ``FakeWorld``. Expected
digests are computed here with ``hashlib``, expected limits are literal numbers
from the API Reference, and listings are checked against each test's own ledger
of what it pushed. No test reads the model's private state.

A green suite proves the MODELLED behaviour only. It proves nothing about hosted
ECR: each behaviour without an official source is a named hypothesis, and the
hosted conformance suite (roadmap M3-09) decides it.

No network, no AWS SDK, no credentials: see ``ModelBoundary``.
"""
from __future__ import annotations

import ast
import dataclasses
import hashlib
import inspect
import json
import sys
import unittest

import tests.reference_ecr.model as model
from tests.reference_ecr.model import (
    DOCKER_MANIFEST_LIST,
    DOCKER_MANIFEST_V1,
    DOCKER_MANIFEST_V2,
    ECRClient,
    ECRError,
    FakeWorld,
    Hypotheses,
    NotModelled,
    OCI_INDEX,
    OCI_MANIFEST,
    ResponseLost,
)

# AWS documentation example accounts: no real account appears in these tests.
ACCOUNT = "111122223333"
OTHER_ACCOUNT = "444455556666"
REGION = "us-east-1"
OTHER_REGION = "sa-east-1"
RUNTIME = "image-base-go1-26"
DEV_REPO = "image-base-go1-26-dev"
OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
OCI_LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
SIGSTORE_BUNDLE = "application/vnd.dev.sigstore.bundle.v0.3+json"
SPDX = "application/spdx+json"


def sha256(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def blob(label: str) -> str:
    return sha256("blob:" + label)


def image_manifest(label, *, media_type=OCI_MANIFEST, include_media_type=True, subject=None,
                   artifact_type=None, config_type=OCI_CONFIG, annotations=None, layers=None) -> str:
    document = {"schemaVersion": 2}
    if include_media_type:
        document["mediaType"] = media_type
    if artifact_type is not None:
        document["artifactType"] = artifact_type
    document["config"] = {"mediaType": config_type, "digest": blob(label + "/config"), "size": 2}
    chosen = [blob(label + "/layer")] if layers is None else layers
    document["layers"] = [{"mediaType": OCI_LAYER, "digest": digest, "size": 7} for digest in chosen]
    if subject is not None:
        document["subject"] = {"mediaType": OCI_INDEX, "digest": subject, "size": 1}
    if annotations:
        document["annotations"] = annotations
    return json.dumps(document, sort_keys=True, separators=(",", ":"))


def index_manifest(children, *, label="index", media_type=OCI_INDEX) -> str:
    platforms = ("amd64", "arm64", "s390x", "ppc64le")
    document = {
        "schemaVersion": 2,
        "mediaType": media_type,
        "manifests": [
            {"mediaType": OCI_MANIFEST, "digest": digest, "size": 100,
             "platform": {"architecture": platforms[position % 4], "os": "linux"}}
            for position, digest in enumerate(children)
        ],
        "annotations": {"test.label": label},
    }
    return json.dumps(document, sort_keys=True, separators=(",", ":"))


def blobs_in(text: str) -> list:
    document = json.loads(text)
    return [document["config"]["digest"]] + [layer["digest"] for layer in document["layers"]]


class Arranged:
    """One registry, arranged through the test-only API and filled through PutImage."""

    def __init__(self, world, account=ACCOUNT, region=REGION):
        self.world = world
        self.registry = world.registry(account, region)
        self.client = world.client(account, region)

    def repo(self, name=RUNTIME, mutability="IMMUTABLE_WITH_EXCLUSION", filters=("stable",)):
        if mutability not in ("IMMUTABLE_WITH_EXCLUSION", "MUTABLE_WITH_EXCLUSION"):
            filters = ()
        self.registry.create_repository(name, mutability=mutability, exclusion_filters=filters)
        return name

    def manifest(self, repo, label, tag=None, **options):
        text = image_manifest(label, **options)
        self.registry.seed_blobs(repo, *blobs_in(text))
        request = {"repositoryName": repo, "imageManifest": text}
        if tag is not None:
            request["imageTag"] = tag
        if not options.get("include_media_type", True):
            request["imageManifestMediaType"] = options.get("media_type", OCI_MANIFEST)
        self.client.put_image(**request)
        return text, sha256(text)

    def index(self, repo, label, tag=None):
        children = [self.manifest(repo, f"{label}-{arch}")[1] for arch in ("amd64", "arm64")]
        text = index_manifest(children, label=label)
        request = {"repositoryName": repo, "imageManifest": text}
        if tag is not None:
            request["imageTag"] = tag
        self.client.put_image(**request)
        return text, sha256(text), children


def stable_of(client, repository=RUNTIME, registry_id=None):
    request = {"repositoryName": repository, "imageIds": [{"imageTag": "stable"}]}
    if registry_id is not None:
        request["registryId"] = registry_id
    details = client.describe_images(**request)["imageDetails"]
    return [detail["imageDigest"] for detail in details]


def raised(test, call, expected=ECRError):
    with test.assertRaises(expected) as caught:
        call()
    return caught.exception


def drain(call, **request):
    """Every page of a listing operation; returns (items, pages).

    A listing that keeps returning tokens past 1,000 pages fails the test instead
    of hanging it."""
    key = {"describe_images": "imageDetails", "list_image_referrers": "referrers",
           "describe_repositories": "repositories"}[call.__name__]
    items = []
    for pages in range(1, 1001):
        response = call(**request)
        items.extend(response[key])
        if "nextToken" not in response:
            return items, pages
        request = dict(request, nextToken=response["nextToken"])
    raise AssertionError("the listing did not end within 1,000 pages")


class RegistriesAndAddressing(unittest.TestCase):
    """Q-M3: one registry per (account, region). A wrong destination is another
    registry, never an absent image (E-36, E-37); H-15 and H-11."""

    def test_each_account_and_region_is_its_own_registry(self):
        world = FakeWorld()
        east, west = Arranged(world, ACCOUNT, REGION), Arranged(world, ACCOUNT, "us-west-2")
        east.repo()
        west.repo()
        _, east_digest, _ = east.index(RUNTIME, "east", tag="stable")
        _, west_digest, _ = west.index(RUNTIME, "west", tag="stable")
        self.assertNotEqual(east_digest, west_digest)
        self.assertEqual(stable_of(east.client), [east_digest])
        self.assertEqual(stable_of(west.client), [west_digest])

    def test_default_registry_is_the_callers_own(self):
        arranged = Arranged(FakeWorld())
        arranged.repo()
        arranged.index(RUNTIME, "r1", tag="stable")
        implicit = arranged.client.describe_images(repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}])
        explicit = arranged.client.describe_images(
            repositoryName=RUNTIME, registryId=ACCOUNT, imageIds=[{"imageTag": "stable"}])
        self.assertEqual(implicit, explicit)
        self.assertEqual(implicit["imageDetails"][0]["registryId"], ACCOUNT)

    def test_wrong_region_is_repository_not_found_not_absence(self):
        world = FakeWorld()
        arranged = Arranged(world)
        arranged.repo()
        arranged.index(RUNTIME, "r1", tag="stable")
        elsewhere = world.client(ACCOUNT, OTHER_REGION)
        error = raised(self, lambda: elsewhere.describe_images(
            repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}]))
        self.assertEqual((error.code, error.status), ("RepositoryNotFoundException", 400))

    def test_same_repository_name_in_another_account_holds_other_content(self):
        world = FakeWorld()
        dev, hom = Arranged(world, ACCOUNT), Arranged(world, OTHER_ACCOUNT)
        dev.repo()
        hom.repo()
        _, dev_digest, _ = dev.index(RUNTIME, "dev", tag="stable")
        _, hom_digest, _ = hom.index(RUNTIME, "hom", tag="stable")
        self.assertEqual(stable_of(dev.client), [dev_digest])
        self.assertEqual(stable_of(hom.client), [hom_digest])

    def test_cross_account_call_without_grant_is_access_denied(self):
        world = FakeWorld()
        owner = Arranged(world)
        owner.repo()
        owner.index(RUNTIME, "r1", tag="stable")
        stranger = world.client(OTHER_ACCOUNT, REGION)
        calls = (
            lambda: stranger.describe_images(repositoryName=RUNTIME, registryId=ACCOUNT),
            lambda: stranger.batch_get_image(repositoryName=RUNTIME, registryId=ACCOUNT,
                                             imageIds=[{"imageTag": "stable"}]),
            lambda: stranger.describe_repositories(registryId=ACCOUNT),
            lambda: stranger.describe_repositories(registryId=ACCOUNT, repositoryNames=[RUNTIME]),
        )
        for call in calls:
            error = raised(self, call)
            self.assertEqual((error.code, error.status), ("AccessDeniedException", 403))

    def test_granted_account_reaches_the_other_registry(self):
        world = FakeWorld()
        owner = Arranged(world)
        owner.repo()
        _, digest, _ = owner.index(RUNTIME, "r1", tag="stable")
        owner.registry.grant_account(RUNTIME, OTHER_ACCOUNT)
        reader = world.client(OTHER_ACCOUNT, REGION)
        self.assertEqual(stable_of(reader, registry_id=ACCOUNT), [digest])

    def test_cross_account_absent_repository_follows_h11(self):
        for reading in ("AccessDeniedException", "RepositoryNotFoundException"):
            world = FakeWorld(Hypotheses(cross_account_absent_repository=reading))
            stranger = world.client(OTHER_ACCOUNT, REGION)
            error = raised(self, lambda: stranger.describe_images(repositoryName="absent", registryId=ACCOUNT))
            self.assertEqual(error.code, reading)

    def test_malformed_registry_id_is_invalid_parameter(self):
        arranged = Arranged(FakeWorld())
        arranged.repo()
        error = raised(self, lambda: arranged.client.describe_images(repositoryName=RUNTIME, registryId="1234"))
        self.assertEqual((error.code, error.status), ("InvalidParameterException", 400))


class RepositoryArrangement(unittest.TestCase):
    """The test-only stand-in for infrastructure code checks what the API documents."""

    def test_repository_names_follow_the_documented_pattern_and_length(self):
        registry = FakeWorld().registry(ACCOUNT, REGION)
        for name in ("Image-Base", "a", "-lead", "trail-", "x" * 257, "a//b"):
            with self.assertRaises(ValueError):
                registry.create_repository(name)
        for name in ("ab", "image-base-go1-26", "team/image.base_x", "x" * 256):
            registry.create_repository(name)

    def test_exclusion_filters_belong_to_the_exclusion_settings(self):
        registry = FakeWorld().registry(ACCOUNT, REGION)
        cases = (
            ("IMMUTABLE_WITH_EXCLUSION", ()),
            ("IMMUTABLE_WITH_EXCLUSION", ("a", "b", "c", "d", "e", "f")),
            ("MUTABLE_WITH_EXCLUSION", ("st@ble",)),
            ("IMMUTABLE_WITH_EXCLUSION", ("x" * 129,)),
            ("MUTABLE", ("stable",)),
            ("SOMETIMES", ()),
        )
        for position, (mutability, filters) in enumerate(cases):
            with self.assertRaises(ValueError):
                registry.create_repository(f"repo-{position}", mutability=mutability, exclusion_filters=filters)
        registry.create_repository("five-filters", mutability="MUTABLE_WITH_EXCLUSION",
                                   exclusion_filters=("a", "b*", "c.d", "e-f", "g_h"))

    def test_a_repository_is_created_once(self):
        registry = FakeWorld().registry(ACCOUNT, REGION)
        registry.create_repository(RUNTIME)
        with self.assertRaises(ValueError):
            registry.create_repository(RUNTIME)


class DescribeRepositoriesOperation(unittest.TestCase):
    """DescribeRepositories: configuration as the API reports it, paginated."""

    def test_named_repositories_report_mutability_and_filters(self):
        arranged = Arranged(FakeWorld())
        arranged.repo()
        arranged.repo("plain", mutability="MUTABLE")
        repositories = arranged.client.describe_repositories(repositoryNames=[RUNTIME, "plain"])["repositories"]
        self.assertEqual(repositories[0], {
            "registryId": ACCOUNT,
            "repositoryName": RUNTIME,
            "repositoryArn": f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{RUNTIME}",
            "repositoryUri": f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/{RUNTIME}",
            "imageTagMutability": "IMMUTABLE_WITH_EXCLUSION",
            "imageTagMutabilityExclusionFilters": [{"filter": "stable", "filterType": "WILDCARD"}],
        })
        self.assertEqual(repositories[1]["imageTagMutability"], "MUTABLE")
        self.assertNotIn("imageTagMutabilityExclusionFilters", repositories[1])

    def test_one_absent_name_fails_the_call(self):
        arranged = Arranged(FakeWorld())
        arranged.repo()
        error = raised(self, lambda: arranged.client.describe_repositories(repositoryNames=[RUNTIME, "absent"]))
        self.assertEqual(error.code, "RepositoryNotFoundException")

    def test_listing_paginates_with_an_opaque_token(self):
        arranged = Arranged(FakeWorld())
        for name in ("repo-a", "repo-b", "repo-c"):
            arranged.repo(name, mutability="MUTABLE")
        first = arranged.client.describe_repositories(maxResults=2)
        self.assertEqual([item["repositoryName"] for item in first["repositories"]], ["repo-a", "repo-b"])
        self.assertFalse(first["nextToken"].isdigit())
        last = arranged.client.describe_repositories(maxResults=2, nextToken=first["nextToken"])
        self.assertEqual([item["repositoryName"] for item in last["repositories"]], ["repo-c"])
        self.assertNotIn("nextToken", last)

    def test_listing_default_page_is_100_and_maximum_1000(self):
        arranged = Arranged(FakeWorld())
        for number in range(101):
            arranged.repo(f"repo-{number:03d}", mutability="MUTABLE")
        first = arranged.client.describe_repositories()
        self.assertEqual(len(first["repositories"]), 100)
        self.assertIn("nextToken", first)
        self.assertEqual(len(arranged.client.describe_repositories(maxResults=1000)["repositories"]), 101)
        for bad in (0, 1001):
            error = raised(self, lambda: arranged.client.describe_repositories(maxResults=bad))
            self.assertEqual(error.code, "InvalidParameterException")

    def test_pagination_cannot_be_combined_with_names(self):
        arranged = Arranged(FakeWorld())
        arranged.repo()
        for extra in ({"maxResults": 1}, {"nextToken": "x"}):
            error = raised(self, lambda: arranged.client.describe_repositories(repositoryNames=[RUNTIME], **extra))
            self.assertEqual(error.code, "InvalidParameterException")


class PutImageManifests(unittest.TestCase):
    """PutImage stores one manifest by the digest of its exact text, and copies
    nothing: config, layers and children must already be in the repository."""

    def setUp(self):
        self.arranged = Arranged(FakeWorld())
        self.arranged.repo()
        self.client = self.arranged.client

    def test_digest_is_the_sha256_of_the_exact_text(self):
        text = json.dumps(json.loads(image_manifest("spaced")), indent=2)
        self.arranged.registry.seed_blobs(RUNTIME, *blobs_in(text))
        response = self.client.put_image(repositoryName=RUNTIME, imageManifest=text)
        self.assertEqual(response["image"]["imageId"]["imageDigest"], sha256(text))
        read = self.client.batch_get_image(repositoryName=RUNTIME, imageIds=[{"imageDigest": sha256(text)}])
        self.assertEqual(read["images"][0]["imageManifest"], text)

    def test_reserialised_manifest_is_another_image(self):
        compact = image_manifest("same-content")
        spaced = json.dumps(json.loads(compact), indent=2)
        self.arranged.registry.seed_blobs(RUNTIME, *blobs_in(compact))
        for text in (compact, spaced):
            self.client.put_image(repositoryName=RUNTIME, imageManifest=text)
        self.assertNotEqual(sha256(compact), sha256(spaced))
        listed = [detail["imageDigest"] for detail in
                  self.client.describe_images(repositoryName=RUNTIME)["imageDetails"]]
        self.assertEqual(sorted(listed), sorted([sha256(compact), sha256(spaced)]))

    def test_declared_digest_mismatch_is_refused_without_effect(self):
        text = image_manifest("declared")
        self.arranged.registry.seed_blobs(RUNTIME, *blobs_in(text))
        error = raised(self, lambda: self.client.put_image(
            repositoryName=RUNTIME, imageManifest=text, imageDigest=sha256("another text")))
        self.assertEqual((error.code, error.status), ("ImageDigestDoesNotMatchException", 400))
        absent = raised(self, lambda: self.client.describe_images(
            repositoryName=RUNTIME, imageIds=[{"imageDigest": sha256(text)}]))
        self.assertEqual(absent.code, "ImageNotFoundException")

    def test_media_type_is_required_when_the_manifest_has_none(self):
        text = image_manifest("typeless", include_media_type=False)
        self.arranged.registry.seed_blobs(RUNTIME, *blobs_in(text))
        error = raised(self, lambda: self.client.put_image(repositoryName=RUNTIME, imageManifest=text))
        self.assertEqual(error.code, "InvalidParameterException")
        self.client.put_image(repositoryName=RUNTIME, imageManifest=text, imageManifestMediaType=OCI_MANIFEST)
        detail = self.client.describe_images(repositoryName=RUNTIME, imageIds=[{"imageDigest": sha256(text)}])
        self.assertEqual(detail["imageDetails"][0]["imageManifestMediaType"], OCI_MANIFEST)

    def test_media_type_conflict_follows_h19(self):
        text = image_manifest("conflict")
        default = Arranged(FakeWorld())
        default.repo()
        default.registry.seed_blobs(RUNTIME, *blobs_in(text))
        error = raised(self, lambda: default.client.put_image(
            repositoryName=RUNTIME, imageManifest=text, imageManifestMediaType=DOCKER_MANIFEST_V2))
        self.assertEqual(error.code, "InvalidParameterException")
        declared = Arranged(FakeWorld(Hypotheses(media_type_conflict="store_declared")))
        declared.repo()
        declared.registry.seed_blobs(RUNTIME, *blobs_in(text))
        stored = declared.client.put_image(
            repositoryName=RUNTIME, imageManifest=text, imageManifestMediaType=DOCKER_MANIFEST_V2)
        self.assertEqual(stored["image"]["imageManifestMediaType"], DOCKER_MANIFEST_V2)

    def test_layers_must_be_blobs_of_the_same_repository(self):
        self.arranged.repo(DEV_REPO)
        text = image_manifest("runtime-only")
        self.arranged.registry.seed_blobs(RUNTIME, *blobs_in(text))
        error = raised(self, lambda: self.client.put_image(repositoryName=DEV_REPO, imageManifest=text))
        self.assertEqual((error.code, error.status), ("LayersNotFoundException", 400))
        self.assertEqual(self.client.describe_images(repositoryName=DEV_REPO)["imageDetails"], [])
        self.client.put_image(repositoryName=RUNTIME, imageManifest=text)

    def test_missing_config_blob_is_layers_not_found(self):
        text = image_manifest("no-config")
        self.arranged.registry.seed_blobs(RUNTIME, blobs_in(text)[1])
        error = raised(self, lambda: self.client.put_image(repositoryName=RUNTIME, imageManifest=text))
        self.assertEqual(error.code, "LayersNotFoundException")

    def test_archived_blob_does_not_satisfy_a_layer(self):
        text = image_manifest("archived-layer")
        self.arranged.registry.seed_blobs(RUNTIME, *blobs_in(text))
        self.arranged.registry.set_blob_availability(RUNTIME, blobs_in(text)[1], "ARCHIVED")
        error = raised(self, lambda: self.client.put_image(repositoryName=RUNTIME, imageManifest=text))
        self.assertEqual(error.code, "LayersNotFoundException")

    def test_index_needs_its_children_in_the_repository(self):
        _, amd64 = self.arranged.manifest(RUNTIME, "child-amd64")
        arm64_text = image_manifest("child-arm64")
        index = index_manifest([amd64, sha256(arm64_text)], label="incomplete")
        error = raised(self, lambda: self.client.put_image(repositoryName=RUNTIME, imageManifest=index))
        self.assertEqual((error.code, error.status), ("ReferencedImagesNotFoundException", 400))
        listed = [d["imageDigest"] for d in self.client.describe_images(repositoryName=RUNTIME)["imageDetails"]]
        self.assertEqual(listed, [amd64])
        self.arranged.registry.seed_blobs(RUNTIME, *blobs_in(arm64_text))
        self.client.put_image(repositoryName=RUNTIME, imageManifest=arm64_text)
        response = self.client.put_image(repositoryName=RUNTIME, imageManifest=index, imageTag="r1")
        self.assertEqual(response["image"]["imageId"], {"imageDigest": sha256(index), "imageTag": "r1"})

    def test_a_docker_manifest_list_is_an_index_too(self):
        _, child = self.arranged.manifest(RUNTIME, "docker-child", media_type=DOCKER_MANIFEST_V2)
        missing = index_manifest([child, sha256("absent child")], label="list", media_type=DOCKER_MANIFEST_LIST)
        error = raised(self, lambda: self.client.put_image(repositoryName=RUNTIME, imageManifest=missing))
        self.assertEqual(error.code, "ReferencedImagesNotFoundException")

    def test_a_referrer_is_accepted_before_its_subject(self):
        subject = sha256("subject pushed later")
        _, referrer = self.arranged.manifest(RUNTIME, "early-signature", subject=subject,
                                             artifact_type=SIGSTORE_BUNDLE)
        listed = self.client.list_image_referrers(repositoryName=RUNTIME, subjectId={"imageDigest": subject})
        self.assertEqual([item["digest"] for item in listed["referrers"]], [referrer])

    def test_manifest_and_tag_length_limits(self):
        base = image_manifest("big", annotations={"pad": ""})
        largest = image_manifest("big", annotations={"pad": "a" * (4_194_304 - len(base))})
        self.assertEqual(len(largest), 4_194_304)
        self.arranged.registry.seed_blobs(RUNTIME, *blobs_in(largest))
        self.client.put_image(repositoryName=RUNTIME, imageManifest=largest)
        too_large = image_manifest("big", annotations={"pad": "a" * (4_194_305 - len(base))})
        cases = (
            {"imageManifest": too_large},
            {"imageManifest": ""},
            {"imageManifest": largest, "imageTag": "t" * 301},
            {"imageManifest": largest, "imageTag": ""},
        )
        for request in cases:
            error = raised(self, lambda: self.client.put_image(repositoryName=RUNTIME, **request))
            self.assertEqual(error.code, "InvalidParameterException")
        self.client.put_image(repositoryName=RUNTIME, imageManifest=largest, imageTag="t" * 300)

    def test_a_manifest_must_be_a_json_object(self):
        for text in ("not json", "[1, 2]", '"text"'):
            error = raised(self, lambda: self.client.put_image(repositoryName=RUNTIME, imageManifest=text))
            self.assertEqual(error.code, "InvalidParameterException")

    def test_schema_1_and_unknown_media_types_are_outside_the_model(self):
        text = image_manifest("legacy", include_media_type=False)
        for media_type in (DOCKER_MANIFEST_V1, "application/x-unknown+json"):
            with self.assertRaises(NotModelled):
                self.client.put_image(repositoryName=RUNTIME, imageManifest=text, imageManifestMediaType=media_type)


def tag_moves(arranged, repo, tag):
    """True when ``tag`` moves to a second image, False when it is refused."""
    arranged.manifest(repo, f"{repo}/{tag}/first", tag=tag)
    try:
        arranged.manifest(repo, f"{repo}/{tag}/second", tag=tag)
    except ECRError as error:
        if error.code != "ImageTagAlreadyExistsException":
            raise
        return False
    return True


class TagsAndMutability(unittest.TestCase):
    """Tags point at digests; mutability and WILDCARD exclusions decide which tags
    move (E-14, E-16, E-17, E-32; H-06, H-27). There is no compare-and-swap."""

    def test_mutable_repository_moves_a_tag_and_keeps_the_old_image(self):
        arranged = Arranged(FakeWorld())
        arranged.repo("plain", mutability="MUTABLE")
        _, first, _ = arranged.index("plain", "first", tag="stable")
        _, second, _ = arranged.index("plain", "second", tag="stable")
        self.assertEqual(stable_of(arranged.client, "plain"), [second])
        old = arranged.client.describe_images(repositoryName="plain", imageIds=[{"imageDigest": first}])
        self.assertNotIn("imageTags", old["imageDetails"][0])

    def test_immutable_repository_refuses_an_existing_tag_without_effect(self):
        arranged = Arranged(FakeWorld())
        arranged.repo("locked", mutability="IMMUTABLE")
        _, first = arranged.manifest("locked", "first", tag="stable")
        text = image_manifest("second")
        arranged.registry.seed_blobs("locked", *blobs_in(text))
        error = raised(self, lambda: arranged.client.put_image(
            repositoryName="locked", imageManifest=text, imageTag="stable"))
        self.assertEqual((error.code, error.status), ("ImageTagAlreadyExistsException", 400))
        self.assertEqual(stable_of(arranged.client, "locked"), [first])
        absent = raised(self, lambda: arranged.client.describe_images(
            repositoryName="locked", imageIds=[{"imageDigest": sha256(text)}]))
        self.assertEqual(absent.code, "ImageNotFoundException")

    def test_immutable_with_exclusion_keeps_build_tags_and_frees_stable(self):
        arranged = Arranged(FakeWorld())
        arranged.repo()
        self.assertFalse(tag_moves(arranged, RUNTIME, "231026-1200-r7-a1"))
        self.assertTrue(tag_moves(arranged, RUNTIME, "stable"))

    def test_mutable_with_exclusion_locks_only_the_matching_tags(self):
        arranged = Arranged(FakeWorld())
        arranged.repo("mostly-mutable", mutability="MUTABLE_WITH_EXCLUSION", filters=("release-*",))
        self.assertFalse(tag_moves(arranged, "mostly-mutable", "release-1"))
        self.assertTrue(tag_moves(arranged, "mostly-mutable", "latest"))

    def test_wildcard_reading_h27(self):
        arranged = Arranged(FakeWorld())
        arranged.repo("wild", filters=("release-*", "v1.0"))
        expectations = {
            "release-": True,
            "release-2026": True,
            "xrelease-1": False,
            "v1.0": True,
            "v1.0.1": False,
            "v1x0": False,
            "RELEASE-1": False,
        }
        for tag, moves in expectations.items():
            self.assertEqual(tag_moves(arranged, "wild", tag), moves, tag)

    def test_identical_push_is_image_already_exists_and_confirms_nothing(self):
        world = FakeWorld()
        factory = Arranged(world)
        factory.repo()
        text, digest, _ = factory.index(RUNTIME, "candidate", tag="stable")
        error = raised(self, lambda: factory.client.put_image(
            repositoryName=RUNTIME, imageManifest=text, imageTag="stable"))
        self.assertEqual((error.code, error.status), ("ImageAlreadyExistsException", 400))
        self.assertEqual(stable_of(factory.client), [digest])
        _, other, _ = Arranged(world).index(RUNTIME, "someone-else", tag="stable")
        self.assertEqual(stable_of(factory.client), [other])

    def test_identical_push_on_an_immutable_tag_follows_h06(self):
        for reading in ("ImageAlreadyExistsException", "ImageTagAlreadyExistsException"):
            arranged = Arranged(FakeWorld(Hypotheses(identical_push_on_immutable_tag=reading)))
            arranged.repo()
            text, _ = arranged.manifest(RUNTIME, "build", tag="231026-1200-r7-a1")
            error = raised(self, lambda: arranged.client.put_image(
                repositoryName=RUNTIME, imageManifest=text, imageTag="231026-1200-r7-a1"))
            self.assertEqual(error.code, reading)

    def test_untagged_repush_is_image_already_exists(self):
        arranged = Arranged(FakeWorld())
        arranged.repo()
        text, _ = arranged.manifest(RUNTIME, "untagged")
        error = raised(self, lambda: arranged.client.put_image(repositoryName=RUNTIME, imageManifest=text))
        self.assertEqual(error.code, "ImageAlreadyExistsException")

    def test_retagging_an_existing_image_adds_a_tag(self):
        arranged = Arranged(FakeWorld())
        arranged.repo()
        text, digest, _ = arranged.index(RUNTIME, "candidate", tag="231026-1200-r7-a1")
        arranged.client.put_image(repositoryName=RUNTIME, imageManifest=text, imageTag="stable")
        detail = arranged.client.describe_images(repositoryName=RUNTIME, imageIds=[{"imageDigest": digest}])
        self.assertEqual(detail["imageDetails"][0]["imageTags"], ["231026-1200-r7-a1", "stable"])

    def test_legacy_signature_tag_is_an_ordinary_immutable_tag(self):
        arranged = Arranged(FakeWorld())
        arranged.repo()
        _, subject, _ = arranged.index(RUNTIME, "signed")
        legacy_tag = subject.replace("sha256:", "sha256-") + ".sig"
        arranged.manifest(RUNTIME, "signature-1", tag=legacy_tag)
        text = image_manifest("signature-2")
        arranged.registry.seed_blobs(RUNTIME, *blobs_in(text))
        error = raised(self, lambda: arranged.client.put_image(
            repositoryName=RUNTIME, imageManifest=text, imageTag=legacy_tag))
        self.assertEqual(error.code, "ImageTagAlreadyExistsException")

    def test_stable_is_not_special_to_the_model(self):
        arranged = Arranged(FakeWorld())
        arranged.repo("locked", mutability="IMMUTABLE")
        self.assertFalse(tag_moves(arranged, "locked", "stable"))
        self.assertFalse(tag_moves(arranged, "locked", "any-other-tag"))

    def test_put_image_has_no_precondition_parameter(self):
        parameters = set(inspect.signature(ECRClient.put_image).parameters) - {"self"}
        self.assertEqual(parameters, {"repositoryName", "imageManifest", "registryId",
                                      "imageManifestMediaType", "imageTag", "imageDigest"})


class DescribeImagesOperation(unittest.TestCase):
    """DescribeImages: ids, listings, status and tag filters (E-01, E-02, E-05,
    E-25; H-03, H-13, H-28)."""

    def setUp(self):
        self.arranged = Arranged(FakeWorld())
        self.arranged.repo()
        self.client = self.arranged.client

    def test_by_tag_one_entry_carries_every_tag(self):
        text, digest, _ = self.arranged.index(RUNTIME, "candidate", tag="231026-1200-r7-a1")
        self.client.put_image(repositoryName=RUNTIME, imageManifest=text, imageTag="stable")
        details = self.client.describe_images(repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}])
        self.assertEqual(details, {"imageDetails": [{
            "registryId": ACCOUNT,
            "repositoryName": RUNTIME,
            "imageDigest": digest,
            "imageManifestMediaType": OCI_INDEX,
            "imageStatus": "ACTIVE",
            "imageTags": ["231026-1200-r7-a1", "stable"],
        }]})

    def test_absent_tag_is_image_not_found_exception(self):
        error = raised(self, lambda: self.client.describe_images(
            repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}]))
        self.assertEqual((error.code, error.status), ("ImageNotFoundException", 400))

    def test_absent_repository_is_an_error_for_every_operation(self):
        digest = sha256("anything")
        calls = (
            lambda: self.client.describe_images(repositoryName="absent"),
            lambda: self.client.batch_get_image(repositoryName="absent", imageIds=[{"imageTag": "stable"}]),
            lambda: self.client.put_image(repositoryName="absent", imageManifest=image_manifest("x")),
            lambda: self.client.list_image_referrers(repositoryName="absent", subjectId={"imageDigest": digest}),
            lambda: self.client.batch_check_layer_availability(repositoryName="absent", layerDigests=[digest]),
            lambda: self.client.describe_repositories(repositoryNames=["absent"]),
        )
        for call in calls:
            self.assertEqual(raised(self, call).code, "RepositoryNotFoundException")

    def test_listing_pages_are_opaque_and_independent_of_the_page_size(self):
        pushed = [self.arranged.manifest(RUNTIME, f"image-{number}")[1] for number in range(7)]
        for size in (1, 2, 3, 100):
            items, pages = drain(self.client.describe_images, repositoryName=RUNTIME, maxResults=size)
            digests = [item["imageDigest"] for item in items]
            self.assertEqual(len(digests), len(set(digests)))
            self.assertEqual(set(digests), set(pushed))
            self.assertEqual(pages, -(-7 // size))
        first = self.client.describe_images(repositoryName=RUNTIME, maxResults=3)
        token = first["nextToken"]
        self.assertFalse(token.isdigit())
        for digest in pushed:
            self.assertNotIn(digest.split(":")[1], token)

    def test_listing_follows_the_order_of_the_first_push(self):
        pushed = [self.arranged.manifest(RUNTIME, f"ordered-{number}")[1] for number in range(4)]
        items, _ = drain(self.client.describe_images, repositoryName=RUNTIME, maxResults=1)
        self.assertEqual([item["imageDigest"] for item in items], pushed)

    def test_default_page_is_100_and_maximum_1000(self):
        for number in range(101):
            self.arranged.manifest(RUNTIME, f"bulk-{number}")
        first = self.client.describe_images(repositoryName=RUNTIME)
        self.assertEqual(len(first["imageDetails"]), 100)
        self.assertIn("nextToken", first)
        self.assertEqual(len(self.client.describe_images(repositoryName=RUNTIME, maxResults=1000)["imageDetails"]), 101)
        for bad in (0, 1001, True):
            error = raised(self, lambda: self.client.describe_images(repositoryName=RUNTIME, maxResults=bad))
            self.assertEqual(error.code, "InvalidParameterException")

    def test_image_ids_cannot_be_combined_with_pagination(self):
        for extra in ({"maxResults": 1}, {"nextToken": "x"}):
            error = raised(self, lambda: self.client.describe_images(
                repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}], **extra))
            self.assertEqual(error.code, "InvalidParameterException")

    def test_image_ids_hold_1_to_100_well_formed_ids(self):
        _, digest = self.arranged.manifest(RUNTIME, "repeated", tag="r1")
        hundred = self.client.describe_images(repositoryName=RUNTIME, imageIds=[{"imageTag": "r1"}] * 100)
        self.assertEqual([detail["imageDigest"] for detail in hundred["imageDetails"]], [digest])
        for ids in ([], [{"imageTag": "r1"}] * 101, [{}], [{"imageDigest": "sha256:short"}],
                    [{"imageTag": "t" * 301}], [{"imageTag": "r1", "extra": "x"}]):
            error = raised(self, lambda: self.client.describe_images(repositoryName=RUNTIME, imageIds=ids))
            self.assertEqual(error.code, "InvalidParameterException")

    def test_default_listing_returns_only_active_images(self):
        _, kept = self.arranged.manifest(RUNTIME, "kept")
        _, archived = self.arranged.manifest(RUNTIME, "archived")
        self.arranged.registry.set_image_status(RUNTIME, archived, "ARCHIVED")
        listed = self.client.describe_images(repositoryName=RUNTIME)["imageDetails"]
        self.assertEqual([detail["imageDigest"] for detail in listed], [kept])
        every = self.client.describe_images(repositoryName=RUNTIME, filter={"imageStatus": "ANY"})["imageDetails"]
        self.assertEqual([(d["imageDigest"], d["imageStatus"]) for d in every],
                         [(kept, "ACTIVE"), (archived, "ARCHIVED")])
        only = self.client.describe_images(repositoryName=RUNTIME, filter={"imageStatus": "ARCHIVED"})
        self.assertEqual([detail["imageDigest"] for detail in only["imageDetails"]], [archived])

    def test_tag_status_filter(self):
        _, tagged = self.arranged.manifest(RUNTIME, "tagged", tag="r1")
        _, untagged = self.arranged.manifest(RUNTIME, "untagged")
        for status, expected in (("TAGGED", [tagged]), ("UNTAGGED", [untagged]), ("ANY", [tagged, untagged])):
            listed = self.client.describe_images(repositoryName=RUNTIME, filter={"tagStatus": status})
            self.assertEqual([detail["imageDigest"] for detail in listed["imageDetails"]], expected)

    def test_a_referrer_is_an_image_with_its_subject(self):
        _, subject, _ = self.arranged.index(RUNTIME, "subject", tag="stable")
        _, referrer = self.arranged.manifest(RUNTIME, "signature", subject=subject, artifact_type=SIGSTORE_BUNDLE)
        detail = self.client.describe_images(repositoryName=RUNTIME, imageIds=[{"imageDigest": referrer}])
        self.assertEqual(detail["imageDetails"][0]["subjectManifestDigest"], subject)
        self.assertNotIn("imageTags", detail["imageDetails"][0])

    def test_archived_image_asked_by_id_follows_h03(self):
        _, digest, _ = self.arranged.index(RUNTIME, "candidate", tag="stable")
        self.arranged.registry.set_image_status(RUNTIME, digest, "ARCHIVED")
        error = raised(self, lambda: self.client.describe_images(
            repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}]))
        self.assertEqual(error.code, "ImageNotFoundException")
        visible = self.client.describe_images(
            repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}], filter={"imageStatus": "ANY"})
        self.assertEqual(visible["imageDetails"][0]["imageStatus"], "ARCHIVED")
        other = Arranged(FakeWorld(Hypotheses(describe_by_id_applies_status_filter=False)))
        other.repo()
        _, archived, _ = other.index(RUNTIME, "candidate", tag="stable")
        other.registry.set_image_status(RUNTIME, archived, "ARCHIVED")
        detail = other.client.describe_images(repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}])
        self.assertEqual(detail["imageDetails"][0]["imageStatus"], "ARCHIVED")

    def test_entry_per_tag_reading_h13(self):
        arranged = Arranged(FakeWorld(Hypotheses(describe_images_entry_per_tag=True)))
        arranged.repo()
        text, digest, _ = arranged.index(RUNTIME, "candidate", tag="r1")
        arranged.client.put_image(repositoryName=RUNTIME, imageManifest=text, imageTag="stable")
        details = arranged.client.describe_images(repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}])
        self.assertEqual([(d["imageDigest"], d["imageTags"]) for d in details["imageDetails"]],
                         [(digest, ["r1"]), (digest, ["stable"])])

    def test_tag_and_digest_that_disagree_is_image_not_found(self):
        _, first = self.arranged.manifest(RUNTIME, "first", tag="r1")
        _, second = self.arranged.manifest(RUNTIME, "second")
        error = raised(self, lambda: self.client.describe_images(
            repositoryName=RUNTIME, imageIds=[{"imageTag": "r1", "imageDigest": second}]))
        self.assertEqual(error.code, "ImageNotFoundException")
        same = self.client.describe_images(repositoryName=RUNTIME, imageIds=[{"imageTag": "r1", "imageDigest": first}])
        self.assertEqual(same["imageDetails"][0]["imageDigest"], first)

    def test_unknown_filter_values_are_invalid(self):
        for value in ({"imageStatus": "DELETED"}, {"tagStatus": "SOME"}, {"other": "x"}, "ACTIVE"):
            error = raised(self, lambda: self.client.describe_images(repositoryName=RUNTIME, filter=value))
            self.assertEqual(error.code, "InvalidParameterException")


class BatchGetImageOperation(unittest.TestCase):
    """BatchGetImage: per-item images and failures, exact bytes by digest, and the
    media-type readings (E-06, E-23; H-03, H-04, H-05, H-12, H-25)."""

    def setUp(self):
        self.arranged = Arranged(FakeWorld())
        self.arranged.repo()
        self.client = self.arranged.client

    def test_well_formed_ids_report_images_and_failures_per_item(self):
        # OBSERVED SC-M31/SC-M32: the WELL-FORMED ids each get one answer; the only
        # per-item failures are the lookup outcomes (ImageNotFound,
        # ImageTagDoesNotMatchDigest). A per-id set is returned as images+failures;
        # order and repeats are not relied on, so the answers are compared as sets.
        _, tagged = self.arranged.manifest(RUNTIME, "tagged", tag="r1")
        _, other = self.arranged.manifest(RUNTIME, "other")
        ids = [
            {"imageTag": "r1"},
            {"imageDigest": other},
            {"imageTag": "absent"},
            {"imageTag": "r1", "imageDigest": other},
            {"imageDigest": sha256("never pushed")},
        ]
        response = self.client.batch_get_image(repositoryName=RUNTIME, imageIds=ids)
        self.assertEqual(
            {(image["imageId"].get("imageDigest"), image["imageId"].get("imageTag"))
             for image in response["images"]},
            {(tagged, "r1"), (other, None)})
        self.assertEqual(
            {(tuple(sorted(f["imageId"].items())), f["failureCode"]) for f in response["failures"]},
            {
                (tuple(sorted({"imageTag": "absent"}.items())), "ImageNotFound"),
                (tuple(sorted({"imageTag": "r1", "imageDigest": other}.items())),
                 "ImageTagDoesNotMatchDigest"),
                (tuple(sorted({"imageDigest": sha256("never pushed")}.items())), "ImageNotFound"),
            })

    def test_a_malformed_id_fails_the_whole_call(self):
        # OBSERVED SC-M32: a malformed id (no digest/tag, a non-sha256 digest, an
        # over-length tag) is rejected for the WHOLE call with
        # InvalidParameterException, not reported as a per-item ImageFailure.
        self.arranged.manifest(RUNTIME, "tagged", tag="r1")
        for bad in ({}, {"imageDigest": "sha256:not-hex"}, {"imageTag": "t" * 301}):
            error = raised(self, lambda bad=bad: self.client.batch_get_image(
                repositoryName=RUNTIME, imageIds=[{"imageTag": "r1"}, bad]))
            self.assertEqual((error.code, error.status), ("InvalidParameterException", 400))

    def test_by_digest_returns_the_stored_text_and_type(self):
        text, digest = self.arranged.manifest(RUNTIME, "docker", media_type=DOCKER_MANIFEST_V2)
        image = self.client.batch_get_image(repositoryName=RUNTIME, imageIds=[{"imageDigest": digest}])["images"][0]
        self.assertEqual(image["imageManifest"], text)
        self.assertEqual(image["imageManifestMediaType"], DOCKER_MANIFEST_V2)

    def test_an_index_is_returned_without_accepted_media_types(self):
        text, digest, _ = self.arranged.index(RUNTIME, "candidate", tag="stable")
        image = self.client.batch_get_image(repositoryName=RUNTIME, imageIds=[{"imageDigest": digest}])["images"][0]
        self.assertEqual((image["imageManifest"], image["imageManifestMediaType"]), (text, OCI_INDEX))

    def test_accepted_media_types_are_the_documented_values_h05(self):
        _, digest, _ = self.arranged.index(RUNTIME, "candidate")
        for value in ([OCI_INDEX], ["text/plain"], [], [OCI_MANIFEST] * 101):
            error = raised(self, lambda: self.client.batch_get_image(
                repositoryName=RUNTIME, imageIds=[{"imageDigest": digest}], acceptedMediaTypes=value))
            self.assertEqual(error.code, "InvalidParameterException")
        widened = Arranged(FakeWorld(Hypotheses(accepted_media_types_include_indexes=True)))
        widened.repo()
        text, index_digest, _ = widened.index(RUNTIME, "candidate")
        image = widened.client.batch_get_image(repositoryName=RUNTIME, imageIds=[{"imageDigest": index_digest}],
                                               acceptedMediaTypes=[OCI_INDEX])["images"][0]
        self.assertEqual(image["imageManifest"], text)

    def test_no_translation_by_digest(self):
        for translate in (False, True):
            arranged = Arranged(FakeWorld(Hypotheses(translate_on_tag_read=translate)))
            arranged.repo()
            _, digest = arranged.manifest(RUNTIME, "oci", tag="r1")
            response = arranged.client.batch_get_image(repositoryName=RUNTIME, imageIds=[{"imageDigest": digest}],
                                                       acceptedMediaTypes=[DOCKER_MANIFEST_V2])
            self.assertEqual(response["images"], [])
            self.assertEqual(response["failures"][0]["failureCode"], "ImageNotFound")

    def test_translation_by_tag_is_off_by_default(self):
        self.arranged.manifest(RUNTIME, "oci", tag="r1")
        response = self.client.batch_get_image(repositoryName=RUNTIME, imageIds=[{"imageTag": "r1"}],
                                               acceptedMediaTypes=[DOCKER_MANIFEST_V2])
        self.assertEqual(response["images"], [])

    def test_translation_by_tag_reading_h04_returns_other_bytes(self):
        arranged = Arranged(FakeWorld(Hypotheses(translate_on_tag_read=True)))
        arranged.repo()
        text, digest = arranged.manifest(RUNTIME, "oci", tag="r1")
        image = arranged.client.batch_get_image(repositoryName=RUNTIME, imageIds=[{"imageTag": "r1"}],
                                                acceptedMediaTypes=[DOCKER_MANIFEST_V2])["images"][0]
        self.assertEqual(image["imageManifestMediaType"], DOCKER_MANIFEST_V2)
        self.assertEqual(image["imageId"]["imageDigest"], digest)
        self.assertNotEqual(image["imageManifest"], text)
        self.assertNotEqual(sha256(image["imageManifest"]), digest)

    def test_an_index_is_never_translated(self):
        world = FakeWorld(Hypotheses(translate_on_tag_read=True, accepted_media_types_include_indexes=True))
        arranged = Arranged(world)
        arranged.repo()
        arranged.index(RUNTIME, "candidate", tag="stable")
        response = arranged.client.batch_get_image(repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}],
                                                   acceptedMediaTypes=[OCI_MANIFEST, DOCKER_MANIFEST_LIST])
        self.assertEqual(response["images"], [])

    def test_inactive_image_failure_follows_h03(self):
        for reading in ("ImageNotFound", "ImageInaccessible"):
            arranged = Arranged(FakeWorld(Hypotheses(inactive_image_failure=reading)))
            arranged.repo()
            _, digest, _ = arranged.index(RUNTIME, "candidate", tag="stable")
            arranged.registry.set_image_status(RUNTIME, digest, "ARCHIVED")
            response = arranged.client.batch_get_image(repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}])
            self.assertEqual(response["images"], [])
            self.assertEqual(response["failures"][0]["failureCode"], reading)

    def test_unacceptable_media_type_failure_follows_h25(self):
        arranged = Arranged(FakeWorld(Hypotheses(unacceptable_media_type_failure="ImageInaccessible")))
        arranged.repo()
        _, digest = arranged.manifest(RUNTIME, "oci")
        response = arranged.client.batch_get_image(repositoryName=RUNTIME, imageIds=[{"imageDigest": digest}],
                                                   acceptedMediaTypes=[DOCKER_MANIFEST_V2])
        self.assertEqual(response["failures"][0]["failureCode"], "ImageInaccessible")

    def test_a_repeated_id_is_answered_once_by_identifier(self):
        # OBSERVED SC-M31/SC-H-12: ECR correlates answers by identifier, not by
        # position, and does NOT repeat an answer for a repeated id. A request of
        # [r1, absent, r1] yields exactly one image and one failure.
        self.arranged.manifest(RUNTIME, "r1", tag="r1")
        response = self.client.batch_get_image(
            repositoryName=RUNTIME, imageIds=[{"imageTag": "r1"}, {"imageTag": "absent"}, {"imageTag": "r1"}])
        self.assertEqual([image["imageId"]["imageTag"] for image in response["images"]], ["r1"])
        self.assertEqual([failure["imageId"] for failure in response["failures"]], [{"imageTag": "absent"}])

    def test_image_ids_hold_1_to_100_ids(self):
        for ids in ([], [{"imageTag": "r1"}] * 101, ["r1"], [{"imageTag": "r1", "other": "x"}], [{"imageTag": 1}]):
            error = raised(self, lambda: self.client.batch_get_image(repositoryName=RUNTIME, imageIds=ids))
            self.assertEqual(error.code, "InvalidParameterException")
        # 100 DISTINCT absent tags: each is a separate well-formed id, so none is
        # deduplicated, and each misses with one ImageNotFound failure.
        distinct = [{"imageTag": f"absent-{n:03d}"} for n in range(100)]
        response = self.client.batch_get_image(repositoryName=RUNTIME, imageIds=distinct)
        self.assertEqual(len(response["failures"]), 100)


class ListImageReferrersOperation(unittest.TestCase):
    """ListImageReferrers: referrers by subject, artifactType and status filters,
    pages of 20 up to 50 (E-27, E-28, E-30, E-33, E-35; H-10, H-16, H-22)."""

    def setUp(self):
        self.arranged = Arranged(FakeWorld())
        self.arranged.repo()
        self.client = self.arranged.client
        _, self.subject, _ = self.arranged.index(RUNTIME, "subject", tag="stable")

    def referrers(self, subject=None, **request):
        return self.client.list_image_referrers(
            repositoryName=RUNTIME, subjectId={"imageDigest": subject or self.subject}, **request)["referrers"]

    def test_referrers_report_digest_type_size_status_and_artifact_type(self):
        bundle_text, bundle = self.arranged.manifest(
            RUNTIME, "bundle", subject=self.subject, artifact_type=SIGSTORE_BUNDLE,
            annotations={"dev.sigstore.bundle.content": "dsse-envelope"})
        _, sbom = self.arranged.manifest(RUNTIME, "sbom", subject=self.subject, config_type=SPDX)
        self.arranged.manifest(RUNTIME, "unrelated", subject=sha256("another subject"))
        listed = self.referrers()
        self.assertEqual(listed[0], {
            "digest": bundle,
            "mediaType": OCI_MANIFEST,
            "size": len(bundle_text.encode("utf-8")),
            "artifactStatus": "ACTIVE",
            "artifactType": SIGSTORE_BUNDLE,
            "annotations": {"dev.sigstore.bundle.content": "dsse-envelope"},
        })
        self.assertEqual((listed[1]["digest"], listed[1]["artifactType"]), (sbom, SPDX))
        self.assertNotIn("annotations", listed[1])
        self.assertEqual(len(listed), 2)

    def test_default_listing_hides_archived_referrers(self):
        _, kept = self.arranged.manifest(RUNTIME, "kept", subject=self.subject)
        _, archived = self.arranged.manifest(RUNTIME, "archived", subject=self.subject)
        self.arranged.registry.set_image_status(RUNTIME, archived, "ARCHIVED")
        self.assertEqual([item["digest"] for item in self.referrers()], [kept])
        every = self.referrers(filter={"artifactStatus": "ANY"})
        self.assertEqual([(item["digest"], item["artifactStatus"]) for item in every],
                         [(kept, "ACTIVE"), (archived, "ARCHIVED")])

    def test_artifact_types_filter_and_its_limits(self):
        self.arranged.manifest(RUNTIME, "bundle", subject=self.subject, artifact_type=SIGSTORE_BUNDLE)
        _, sbom = self.arranged.manifest(RUNTIME, "sbom", subject=self.subject, artifact_type=SPDX)
        self.assertEqual([item["digest"] for item in self.referrers(filter={"artifactTypes": [SPDX]})], [sbom])
        self.assertEqual(len(self.referrers(filter={"artifactTypes": []})), 2)
        for value in ({"artifactTypes": ["t"] * 6}, {"artifactTypes": ["x" * 256]}, {"artifactTypes": [""]},
                      {"artifactStatus": "GONE"}, {"other": 1}):
            error = raised(self, lambda: self.referrers(filter=value))
            self.assertEqual(error.code, "InvalidParameterException")

    def test_pages_default_to_20_and_stop_at_50(self):
        pushed = [self.arranged.manifest(RUNTIME, f"referrer-{n}", subject=self.subject)[1] for n in range(21)]
        first = self.client.list_image_referrers(repositoryName=RUNTIME, subjectId={"imageDigest": self.subject})
        self.assertEqual(len(first["referrers"]), 20)
        self.assertIn("nextToken", first)
        for size in (1, 7, 50):
            items, _ = drain(self.client.list_image_referrers, repositoryName=RUNTIME,
                             subjectId={"imageDigest": self.subject}, maxResults=size)
            digests = [item["digest"] for item in items]
            self.assertEqual(len(digests), len(set(digests)))
            self.assertEqual(set(digests), set(pushed))
        for bad in (0, 51):
            error = raised(self, lambda: self.referrers(maxResults=bad))
            self.assertEqual(error.code, "InvalidParameterException")

    def test_a_failure_on_a_later_page_is_not_the_end_of_the_listing(self):
        for number in range(3):
            self.arranged.manifest(RUNTIME, f"referrer-{number}", subject=self.subject)
        self.arranged.world.fail("list_image_referrers", ECRError("ServerException"),
                                 when=lambda request: "nextToken" in request)
        first = self.client.list_image_referrers(
            repositoryName=RUNTIME, subjectId={"imageDigest": self.subject}, maxResults=2)
        self.assertIn("nextToken", first)
        error = raised(self, lambda: self.client.list_image_referrers(
            repositoryName=RUNTIME, subjectId={"imageDigest": self.subject}, maxResults=2,
            nextToken=first["nextToken"]))
        self.assertEqual((error.code, error.status), ("ServerException", 500))

    def test_absent_subject_follows_h10(self):
        absent = sha256("no such subject")
        self.assertEqual(self.referrers(subject=absent), [])
        for reading in ("ImageNotFoundException", "InvalidParameterException"):
            arranged = Arranged(FakeWorld(Hypotheses(referrers_of_absent_subject=reading)))
            arranged.repo()
            error = raised(self, lambda: arranged.client.list_image_referrers(
                repositoryName=RUNTIME, subjectId={"imageDigest": absent}))
            self.assertEqual(error.code, reading)

    def test_a_legacy_signature_tag_is_not_a_referrer(self):
        legacy_tag = self.subject.replace("sha256:", "sha256-") + ".sig"
        self.arranged.manifest(RUNTIME, "legacy-signature", tag=legacy_tag)
        self.assertEqual(self.referrers(), [])
        _, referrer = self.arranged.manifest(RUNTIME, "oci-signature", subject=self.subject)
        self.assertEqual([item["digest"] for item in self.referrers()], [referrer])

    def test_a_referrer_can_have_referrers(self):
        _, attestation = self.arranged.manifest(RUNTIME, "attestation", subject=self.subject)
        _, signature = self.arranged.manifest(RUNTIME, "attestation-signature", subject=attestation)
        self.assertEqual([item["digest"] for item in self.referrers()], [attestation])
        self.assertEqual([item["digest"] for item in self.referrers(subject=attestation)], [signature])

    def test_an_index_present_elsewhere_does_not_bring_its_referrers(self):
        self.arranged.manifest(RUNTIME, "bundle", subject=self.subject)
        self.arranged.manifest(RUNTIME, "sbom", subject=self.subject)
        target = Arranged(self.arranged.world, OTHER_ACCOUNT)
        target.repo()
        _, copied, _ = target.index(RUNTIME, "subject", tag="stable")
        self.assertEqual(copied, self.subject)
        on_target = target.client.list_image_referrers(repositoryName=RUNTIME, subjectId={"imageDigest": copied})
        self.assertEqual(on_target["referrers"], [])
        self.assertEqual(len(self.referrers()), 2)

    def test_the_subject_is_a_digest(self):
        for subject_id in ({"imageTag": "stable"}, {"imageDigest": "sha256:short"}, {}, "digest"):
            error = raised(self, lambda: self.client.list_image_referrers(
                repositoryName=RUNTIME, subjectId=subject_id))
            self.assertEqual(error.code, "InvalidParameterException")

    def test_a_token_belongs_to_its_query(self):
        for number in range(3):
            self.arranged.manifest(RUNTIME, f"referrer-{number}", subject=self.subject)
        first = self.client.list_image_referrers(
            repositoryName=RUNTIME, subjectId={"imageDigest": self.subject}, maxResults=1)
        again = self.client.list_image_referrers(
            repositoryName=RUNTIME, subjectId={"imageDigest": self.subject}, maxResults=1,
            nextToken=first["nextToken"])
        repeated = self.client.list_image_referrers(
            repositoryName=RUNTIME, subjectId={"imageDigest": self.subject}, maxResults=1,
            nextToken=first["nextToken"])
        self.assertEqual(again["referrers"], repeated["referrers"])
        for token, subject in ((first["nextToken"], sha256("other subject")), ("forged", self.subject)):
            error = raised(self, lambda: self.client.list_image_referrers(
                repositoryName=RUNTIME, subjectId={"imageDigest": subject}, nextToken=token))
            self.assertEqual(error.code, "InvalidParameterException")


class BatchCheckLayerAvailabilityOperation(unittest.TestCase):
    """BatchCheckLayerAvailability: blobs per repository (E-11, E-24, E-39; H-18)."""

    def setUp(self):
        self.arranged = Arranged(FakeWorld())
        self.arranged.repo()
        self.client = self.arranged.client

    def test_available_and_archived_layers(self):
        available, archived = blob("available"), blob("archived")
        self.arranged.registry.seed_blobs(RUNTIME, available, archived)
        self.arranged.registry.set_blob_availability(RUNTIME, archived, "ARCHIVED")
        response = self.client.batch_check_layer_availability(
            repositoryName=RUNTIME, layerDigests=[available, archived])
        self.assertEqual(response, {"layers": [
            {"layerDigest": available, "layerAvailability": "AVAILABLE"},
            {"layerDigest": archived, "layerAvailability": "ARCHIVED"},
        ], "failures": []})

    def test_absent_layer_follows_h18(self):
        absent = blob("absent")
        default = self.client.batch_check_layer_availability(repositoryName=RUNTIME, layerDigests=[absent])
        self.assertEqual(default["layers"], [])
        self.assertEqual(default["failures"][0]["failureCode"], "MissingLayerDigest")
        other = Arranged(FakeWorld(Hypotheses(absent_layer="UNAVAILABLE")))
        other.repo()
        reading = other.client.batch_check_layer_availability(repositoryName=RUNTIME, layerDigests=[absent])
        self.assertEqual(reading, {"layers": [{"layerDigest": absent, "layerAvailability": "UNAVAILABLE"}],
                                   "failures": []})

    def test_a_malformed_digest_is_an_invalid_layer_digest_failure(self):
        response = self.client.batch_check_layer_availability(repositoryName=RUNTIME, layerDigests=["sha256:zz", ""])
        self.assertEqual([failure["failureCode"] for failure in response["failures"]],
                         ["InvalidLayerDigest", "InvalidLayerDigest"])

    def test_layers_belong_to_one_repository(self):
        self.arranged.repo(DEV_REPO)
        layer = blob("runtime-layer")
        self.arranged.registry.seed_blobs(RUNTIME, layer)
        runtime = self.client.batch_check_layer_availability(repositoryName=RUNTIME, layerDigests=[layer])
        dev = self.client.batch_check_layer_availability(repositoryName=DEV_REPO, layerDigests=[layer])
        self.assertEqual(runtime["layers"][0]["layerAvailability"], "AVAILABLE")
        self.assertEqual(dev["layers"], [])

    def test_layer_digests_hold_1_to_100_digests_of_up_to_1000_characters(self):
        for digests in ([], [blob("x")] * 101, ["x" * 1001]):
            error = raised(self, lambda: self.client.batch_check_layer_availability(
                repositoryName=RUNTIME, layerDigests=digests))
            self.assertEqual(error.code, "InvalidParameterException")
        response = self.client.batch_check_layer_availability(repositoryName=RUNTIME, layerDigests=[blob("x")] * 100)
        self.assertEqual(len(response["failures"]), 100)


class FaultsBeforeAndAfterTheEffect(unittest.TestCase):
    """Q-M2: faults before and after the effect, per operation, per item and on a
    later page (E-03, E-04, E-18, E-19; Q-R1)."""

    def setUp(self):
        self.world = FakeWorld()
        self.arranged = Arranged(self.world)
        self.arranged.repo()
        self.client = self.arranged.client
        _, self.old, _ = self.arranged.index(RUNTIME, "old", tag="stable")
        self.new_text, self.new, _ = self.arranged.index(RUNTIME, "new")

    def write_stable(self):
        return self.client.put_image(repositoryName=RUNTIME, imageManifest=self.new_text, imageTag="stable")

    def test_a_fault_before_the_effect_changes_nothing(self):
        self.world.fail("put_image", ECRError("ServerException"))
        self.assertEqual(raised(self, self.write_stable).code, "ServerException")
        self.assertEqual(stable_of(self.client), [self.old])

    def test_a_lost_response_after_the_effect_leaves_the_write_applied(self):
        self.world.fail("put_image", after=True)
        lost = raised(self, self.write_stable, ResponseLost)
        self.assertTrue(lost.applied)
        self.assertEqual(stable_of(self.client), [self.new])
        self.assertEqual(raised(self, self.write_stable).code, "ImageAlreadyExistsException")

    def test_an_error_response_after_the_effect_leaves_the_write_applied(self):
        self.world.fail("put_image", ECRError("ServerException"), after=True)
        self.assertEqual(raised(self, self.write_stable).code, "ServerException")
        self.assertEqual(stable_of(self.client), [self.new])

    def test_a_request_lost_before_the_effect(self):
        self.world.fail("put_image", ResponseLost(applied=False))
        self.assertFalse(raised(self, self.write_stable, ResponseLost).applied)
        self.assertEqual(stable_of(self.client), [self.old])

    def test_throttling_is_a_400_and_the_model_never_retries(self):
        self.world.fail("describe_images", ECRError("ThrottlingException"))
        throttled = raised(self, lambda: stable_of(self.client))
        absent = raised(self, lambda: self.client.describe_images(
            repositoryName=RUNTIME, imageIds=[{"imageTag": "absent"}]))
        self.assertEqual((throttled.code, throttled.status), ("ThrottlingException", 400))
        self.assertEqual(throttled.status, absent.status)
        self.assertEqual(stable_of(self.client), [self.old])

    def test_access_denied_on_the_read_back_after_an_accepted_write(self):
        self.world.fail("describe_images", ECRError("AccessDeniedException"))
        self.write_stable()
        denied = raised(self, lambda: stable_of(self.client))
        self.assertEqual((denied.code, denied.status), ("AccessDeniedException", 403))
        self.assertEqual(stable_of(self.client), [self.new])

    def test_when_and_times_select_the_calls(self):
        self.arranged.repo(DEV_REPO)
        self.arranged.index(DEV_REPO, "dev", tag="stable")
        self.world.fail("describe_images", ECRError("ServiceUnavailable"), times=2,
                        when=lambda request: request["repositoryName"] == DEV_REPO)
        for _ in range(2):
            self.assertEqual(raised(self, lambda: stable_of(self.client, DEV_REPO)).status, 503)
            self.assertEqual(stable_of(self.client), [self.old])
        self.assertEqual(len(stable_of(self.client, DEV_REPO)), 1)

    def test_an_after_fault_waits_for_an_effective_write(self):
        self.world.fail("put_image", after=True)
        refused = raised(self, lambda: self.client.put_image(
            repositoryName=RUNTIME, imageManifest=self.new_text, imageDigest=sha256("mismatch")))
        self.assertEqual(refused.code, "ImageDigestDoesNotMatchException")
        self.assertTrue(raised(self, self.write_stable, ResponseLost).applied)

    def test_reads_have_no_after_effect_fault(self):
        for operation in ("describe_repositories", "describe_images", "batch_get_image",
                          "list_image_referrers", "batch_check_layer_availability"):
            with self.assertRaises(ValueError):
                self.world.fail(operation, after=True)

    def test_fault_arguments_are_checked(self):
        with self.assertRaises(ValueError):
            self.world.fail("put_image")
        with self.assertRaises(ValueError):
            self.world.fail("put_image", ResponseLost(applied=True))
        with self.assertRaises(TypeError):
            self.world.fail("put_image", RuntimeError("not a service error"))
        with self.assertRaises(ValueError):
            self.world.fail("delete_image", ECRError("ServerException"))
        with self.assertRaises(ValueError):
            self.world.fail("put_image", ECRError("ServerException"), times=0)

    def test_a_failure_on_a_later_describe_images_page(self):
        for number in range(3):
            self.arranged.manifest(RUNTIME, f"extra-{number}")
        self.world.fail("describe_images", ECRError("ServerException"), when=lambda request: "nextToken" in request)
        first = self.client.describe_images(repositoryName=RUNTIME, maxResults=2)
        error = raised(self, lambda: self.client.describe_images(
            repositoryName=RUNTIME, maxResults=2, nextToken=first["nextToken"]))
        self.assertEqual(error.code, "ServerException")

    def test_a_failure_for_one_item_of_a_batch(self):
        self.world.fail_item("batch_get_image", "KmsError",
                             when=lambda request, item: item.get("imageTag") == "stable")
        response = self.client.batch_get_image(
            repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}, {"imageDigest": self.new}])
        self.assertEqual([failure["failureCode"] for failure in response["failures"]], ["KmsError"])
        self.assertEqual([image["imageId"]["imageDigest"] for image in response["images"]], [self.new])
        layer = blob("seeded")
        self.arranged.registry.seed_blobs(RUNTIME, layer)
        self.world.fail_item("batch_check_layer_availability", "MissingLayerDigest")
        layers = self.client.batch_check_layer_availability(repositoryName=RUNTIME, layerDigests=[layer])
        self.assertEqual(layers["failures"][0]["failureCode"], "MissingLayerDigest")

    def test_item_failure_codes_are_the_documented_ones(self):
        for operation, code in (("batch_get_image", "Throttled"), ("batch_check_layer_availability", "ImageNotFound"),
                                ("describe_images", "ImageNotFound")):
            with self.assertRaises(ValueError):
                self.world.fail_item(operation, code)

    def test_error_codes_carry_their_documented_status(self):
        expected = {"ThrottlingException": 400, "ImageNotFoundException": 400, "RepositoryNotFoundException": 400,
                    "AccessDeniedException": 403, "ExpiredTokenException": 403, "NotAuthorized": 401,
                    "RequestTimeoutException": 408, "ServerException": 500, "InternalFailure": 500,
                    "ServiceUnavailable": 503}
        for code, status in expected.items():
            self.assertEqual(ECRError(code).status, status, code)
        with self.assertRaises(ValueError):
            ECRError("MadeUpException")


class ArchiveAndRestore(unittest.TestCase):
    """Archive and restore as a state change through the test-only API, with no
    lifecycle engine (Q-M1; E-05; H-03, H-24)."""

    def setUp(self):
        self.arranged = Arranged(FakeWorld())
        self.arranged.repo()
        self.client = self.arranged.client
        self.text, self.digest, _ = self.arranged.index(RUNTIME, "candidate", tag="stable")

    def test_archive_and_restore_through_the_test_api(self):
        self.arranged.registry.set_image_status(RUNTIME, self.digest, "ARCHIVED")
        self.assertNotIn(self.digest, [d["imageDigest"] for d in
                                       self.client.describe_images(repositoryName=RUNTIME)["imageDetails"]])
        self.arranged.registry.set_image_status(RUNTIME, self.digest, "ACTIVE")
        self.assertEqual(stable_of(self.client), [self.digest])
        read = self.client.batch_get_image(repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}])
        self.assertEqual(read["images"][0]["imageManifest"], self.text)

    def test_repushing_an_archived_image_restores_it(self):
        self.arranged.registry.set_image_status(RUNTIME, self.digest, "ARCHIVED")
        self.client.put_image(repositoryName=RUNTIME, imageManifest=self.text, imageTag="stable")
        self.assertEqual(stable_of(self.client), [self.digest])

    def test_activating_is_not_yet_pullable(self):
        self.arranged.registry.set_image_status(RUNTIME, self.digest, "ACTIVATING")
        read = self.client.batch_get_image(repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}])
        self.assertEqual(read["failures"][0]["failureCode"], "ImageNotFound")
        listed = self.client.describe_images(repositoryName=RUNTIME, filter={"imageStatus": "ACTIVATING"})
        self.assertEqual([detail["imageDigest"] for detail in listed["imageDetails"]], [self.digest])

    def test_status_arrangement_is_checked(self):
        with self.assertRaises(ValueError):
            self.arranged.registry.set_image_status(RUNTIME, self.digest, "DELETED")
        with self.assertRaises(ValueError):
            self.arranged.registry.set_image_status(RUNTIME, sha256("never pushed"), "ARCHIVED")
        with self.assertRaises(ValueError):
            self.arranged.registry.set_blob_availability(RUNTIME, blob("never seeded"), "ARCHIVED")


class InterleavingsWithoutLocks(unittest.TestCase):
    """Q-M5 and G1: writers interleave only through the public API; the model has
    no lock, no fencing and no transaction (E-15, E-21, E-22)."""

    def test_another_writer_between_the_write_and_the_read_back_wins(self):
        world = FakeWorld()
        factory, intruder = Arranged(world), Arranged(world)
        factory.repo()
        candidate_text, candidate, _ = factory.index(RUNTIME, "candidate")
        intruder_text, intruder_digest, _ = intruder.index(RUNTIME, "intruder")
        factory.client.put_image(repositoryName=RUNTIME, imageManifest=candidate_text, imageTag="stable")
        intruder.client.put_image(repositoryName=RUNTIME, imageManifest=intruder_text, imageTag="stable")
        self.assertEqual(stable_of(factory.client), [intruder_digest])
        self.assertNotEqual(candidate, intruder_digest)

    def test_no_transaction_across_repositories(self):
        world = FakeWorld()
        arranged = Arranged(world)
        arranged.repo()
        arranged.repo(DEV_REPO)
        _, runtime_old, _ = arranged.index(RUNTIME, "runtime-old", tag="stable")
        _, dev_old, _ = arranged.index(DEV_REPO, "dev-old", tag="stable")
        runtime_text, runtime_new, _ = arranged.index(RUNTIME, "runtime-new")
        dev_text, _, _ = arranged.index(DEV_REPO, "dev-new")
        world.fail("put_image", ECRError("ServerException"), when=lambda request: request["repositoryName"] == DEV_REPO)
        arranged.client.put_image(repositoryName=RUNTIME, imageManifest=runtime_text, imageTag="stable")
        raised(self, lambda: arranged.client.put_image(repositoryName=DEV_REPO, imageManifest=dev_text,
                                                       imageTag="stable"))
        self.assertEqual(stable_of(arranged.client), [runtime_new])
        self.assertEqual(stable_of(arranged.client, DEV_REPO), [dev_old])
        self.assertNotEqual(runtime_old, runtime_new)

    def test_each_artifact_keeps_its_own_digest(self):
        arranged = Arranged(FakeWorld())
        arranged.repo()
        arranged.repo(DEV_REPO)
        _, runtime, _ = arranged.index(RUNTIME, "release-runtime", tag="stable")
        _, dev, _ = arranged.index(DEV_REPO, "release-dev", tag="stable")
        self.assertNotEqual(runtime, dev)
        self.assertEqual(stable_of(arranged.client), [runtime])
        self.assertEqual(stable_of(arranged.client, DEV_REPO), [dev])


class ModelBoundary(unittest.TestCase):
    """Q-M4: the model is the storage API only. No application concept, no port
    error, no SDK, no network and nothing from ``src/``."""

    def test_the_model_exports_no_application_concept(self):
        exported = set(model.__all__) | {name for name in dir(model) if not name.startswith("_")}
        for concept in ("Environment", "StableObservation", "ImageCandidate", "Hold", "Receipt", "Release",
                        "Unit", "Quarantine", "Promotion", "Approval", "Policy"):
            self.assertFalse([name for name in exported if concept.lower() in name.lower()], concept)
        for error in (ECRError, ResponseLost, NotModelled):
            self.assertEqual(error.__mro__[1:], (Exception, BaseException, object))

    def test_the_model_imports_nothing_from_src_or_the_network(self):
        with open(model.__file__, "r", encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        forbidden = {"boto3", "botocore", "socket", "http", "urllib", "requests", "aiohttp", "ssl",
                     "subprocess", "os", "distroless_factory", "scripts"}
        self.assertEqual(imported & forbidden, set())
        names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        self.assertNotIn("getenv", names | attributes)
        self.assertNotIn("environ", attributes)

    def test_exercising_the_model_loads_no_sdk_module(self):
        before = set(sys.modules)
        arranged = Arranged(FakeWorld())
        arranged.repo()
        arranged.index(RUNTIME, "candidate", tag="stable")
        arranged.client.batch_get_image(repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}])
        for name in set(sys.modules) - before:
            self.assertNotIn("boto", name)

    def test_responses_are_copies(self):
        arranged = Arranged(FakeWorld())
        arranged.repo()
        arranged.index(RUNTIME, "candidate", tag="stable")
        details = arranged.client.describe_images(repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}])
        details["imageDetails"][0]["imageTags"].append("forged")
        read = arranged.client.batch_get_image(repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}])
        read["images"][0]["imageId"]["imageDigest"] = "forged"
        again = arranged.client.describe_images(repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}])
        self.assertEqual(again["imageDetails"][0]["imageTags"], ["stable"])
        self.assertNotEqual(arranged.client.batch_get_image(
            repositoryName=RUNTIME, imageIds=[{"imageTag": "stable"}])["images"][0]["imageId"]["imageDigest"], "forged")

    def test_requests_are_copied_before_a_fault_sees_them(self):
        world = FakeWorld()
        arranged = Arranged(world)
        arranged.repo()
        seen = []
        world.fail("describe_images", ECRError("ServerException"),
                   when=lambda request: seen.append(request) or False)
        ids = [{"imageTag": "stable"}]
        raised(self, lambda: arranged.client.describe_images(repositoryName=RUNTIME, imageIds=ids))
        seen[0]["imageIds"][0]["imageTag"] = "changed"
        self.assertEqual(ids, [{"imageTag": "stable"}])
        self.assertEqual((seen[0]["operation"], seen[0]["callerAccount"], seen[0]["region"], seen[0]["registryId"]),
                         ("describe_images", ACCOUNT, REGION, ACCOUNT))


class HypothesisSwitches(unittest.TestCase):
    """The default reading of every switchable hypothesis is pinned here, so a
    change to a default is a deliberate change of this file."""

    def test_defaults(self):
        self.assertEqual(dataclasses.asdict(Hypotheses()), {
            "describe_by_id_applies_status_filter": True,
            "inactive_image_failure": "ImageNotFound",
            "translate_on_tag_read": False,
            "accepted_media_types_include_indexes": False,
            "identical_push_on_immutable_tag": "ImageAlreadyExistsException",
            "referrers_of_absent_subject": "list",
            "cross_account_absent_repository": "AccessDeniedException",
            "describe_images_entry_per_tag": False,
            "absent_layer": "MissingLayerDigest",
            "media_type_conflict": "reject",
            "unacceptable_media_type_failure": "ImageNotFound",
        })

    def test_unknown_readings_are_refused(self):
        for options in ({"absent_layer": "maybe"}, {"translate_on_tag_read": 1},
                        {"inactive_image_failure": "Gone"}, {"media_type_conflict": None}):
            with self.assertRaises(ValueError):
                Hypotheses(**options)
        with self.assertRaises(TypeError):
            FakeWorld(hypotheses={"absent_layer": "UNAVAILABLE"})


class ResponseShapes(unittest.TestCase):
    """Response keys follow the API Reference; an optional key with no value is
    omitted and nextToken is absent on the last page (a model simplification)."""

    def setUp(self):
        self.arranged = Arranged(FakeWorld())
        self.arranged.repo()
        self.client = self.arranged.client

    def test_put_image_response(self):
        text = image_manifest("shape")
        self.arranged.registry.seed_blobs(RUNTIME, *blobs_in(text))
        untagged = self.client.put_image(repositoryName=RUNTIME, imageManifest=text)
        self.assertEqual(set(untagged), {"image"})
        self.assertEqual(set(untagged["image"]), {"registryId", "repositoryName", "imageId", "imageManifest",
                                                  "imageManifestMediaType"})
        self.assertEqual(set(untagged["image"]["imageId"]), {"imageDigest"})
        tagged = self.client.put_image(repositoryName=RUNTIME, imageManifest=text, imageTag="r1")
        self.assertEqual(set(tagged["image"]["imageId"]), {"imageDigest", "imageTag"})

    def test_batch_get_image_response(self):
        self.arranged.manifest(RUNTIME, "shape", tag="r1")
        response = self.client.batch_get_image(repositoryName=RUNTIME,
                                               imageIds=[{"imageTag": "r1"}, {"imageTag": "absent"}])
        self.assertEqual(set(response), {"images", "failures"})
        self.assertEqual(set(response["images"][0]), {"registryId", "repositoryName", "imageId", "imageManifest",
                                                      "imageManifestMediaType"})
        self.assertEqual(set(response["failures"][0]), {"imageId", "failureCode", "failureReason"})

    def test_a_terminal_page_has_no_next_token(self):
        _, subject, _ = self.arranged.index(RUNTIME, "subject", tag="stable")
        self.arranged.manifest(RUNTIME, "referrer", subject=subject)
        responses = (
            self.client.describe_images(repositoryName=RUNTIME),
            self.client.describe_repositories(),
            self.client.list_image_referrers(repositoryName=RUNTIME, subjectId={"imageDigest": subject}),
        )
        for response in responses:
            self.assertNotIn("nextToken", response)


if __name__ == "__main__":
    unittest.main()
