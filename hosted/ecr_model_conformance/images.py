"""Deterministic test images for the hosted ECR conformance harness.

Pure stdlib. Imports nothing from ``tests/reference_ecr/`` and reads no file, so
the phase-1 test branch cut from ``7d1a379`` (which has neither the model nor the
premises) carries this module unchanged.

The shapes follow CL-13 §11.2:

* ``A``   — an OCI index over two OCI image manifests (``linux/amd64``,
  ``linux/arm64``), each with a minimal JSON config and one layer;
* ``B``   — the same structure with a different layer, hence a different digest;
* ``S``   — a single OCI image manifest (the candidate that is NOT an index);
* ``L``   — a Docker manifest list over two Docker V2 image manifests (the second
  index media type);
* ``A_nl`` — the bytes of ``A`` with one trailing newline, a different text and so
  a different digest.

A manifest's digest is ``sha256`` of its exact UTF-8 text (model H-20 / M-08).
The generator serialises with fixed separators and sorted keys so the bytes — and
therefore every digest — are identical on every machine and Python version. A
blob (config, layer) is identified only by digest here; phase 1 uploads real
bytes for the same digests through the layer-upload API.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Optional

OCI_INDEX = "application/vnd.oci.image.index.v1+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
OCI_LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
DOCKER_MANIFEST_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
DOCKER_MANIFEST_V2 = "application/vnd.docker.distribution.manifest.v2+json"
DOCKER_CONFIG = "application/vnd.docker.container.image.v1+json"
DOCKER_LAYER = "application/vnd.docker.image.rootfs.diff.tar.gzip"


def _canonical(document: dict) -> str:
    # Fixed separators + sorted keys: the same bytes everywhere. This is the exact
    # text whose sha256 is the image digest (H-20).
    return json.dumps(document, sort_keys=True, separators=(",", ":"))


def _digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _blob(label: str) -> str:
    # A stable synthetic blob digest. Only presence-by-digest matters to the
    # model; phase 1 uploads bytes whose real digest equals this value.
    return _digest("ki11-model-conformance-blob:" + label)


@dataclass(frozen=True)
class Manifest:
    """One image manifest (a child, or the single image ``S``)."""

    label: str
    text: str
    media_type: str
    config_type: str
    config_digest: str
    layer_digest: str

    @property
    def digest(self) -> str:
        return _digest(self.text)

    @property
    def blobs(self) -> tuple:
        return (self.config_digest, self.layer_digest)


@dataclass(frozen=True)
class TestImage:
    """A generated test image: either a single manifest or an index over children."""

    name: str
    text: str
    media_type: str
    children: tuple = ()
    trailing_newline: bool = False
    _child_manifests: tuple = field(default=(), repr=False)

    @property
    def digest(self) -> str:
        return _digest(self.text)

    @property
    def is_index(self) -> bool:
        return self.media_type in (OCI_INDEX, DOCKER_MANIFEST_LIST)

    def child_manifests(self) -> tuple:
        return self._child_manifests


def _image_manifest(label: str, *, media_type: str, config_type: str, layer_type: str,
                    layer_salt: str) -> Manifest:
    config_digest = _blob(f"{label}/config")
    layer_digest = _blob(f"{label}/layer/{layer_salt}")
    document = {
        "schemaVersion": 2,
        "mediaType": media_type,
        "config": {"mediaType": config_type, "digest": config_digest, "size": 2},
        "layers": [{"mediaType": layer_type, "digest": layer_digest, "size": 7}],
    }
    return Manifest(label, _canonical(document), media_type, config_type, config_digest, layer_digest)


def _index(label: str, children: tuple, *, media_type: str, child_type: str) -> str:
    platforms = (("amd64", "linux"), ("arm64", "linux"))
    document = {
        "schemaVersion": 2,
        "mediaType": media_type,
        "manifests": [
            {"mediaType": child_type, "digest": child.digest, "size": 200,
             "platform": {"architecture": platforms[i % 2][0], "os": platforms[i % 2][1]}}
            for i, child in enumerate(children)
        ],
        "annotations": {"org.opencontainers.image.ref.name": label},
    }
    return _canonical(document)


def build_images() -> dict:
    """Every test image, keyed by name. Deterministic: same bytes every run.

    * ``A``/``B``: OCI index over two OCI children, differing only in ``B``'s
      layer salt (so ``A`` and ``B`` are distinct images, M-08).
    * ``S``: a single OCI image manifest (not an index).
    * ``L``: a Docker manifest list over two Docker V2 children.
    * ``A_nl``: ``A`` with one trailing newline (distinct text, distinct digest).
    """
    a_children = (
        _image_manifest("A-amd64", media_type=OCI_MANIFEST, config_type=OCI_CONFIG,
                        layer_type=OCI_LAYER, layer_salt="A"),
        _image_manifest("A-arm64", media_type=OCI_MANIFEST, config_type=OCI_CONFIG,
                        layer_type=OCI_LAYER, layer_salt="A"),
    )
    b_children = (
        _image_manifest("B-amd64", media_type=OCI_MANIFEST, config_type=OCI_CONFIG,
                        layer_type=OCI_LAYER, layer_salt="B"),
        _image_manifest("B-arm64", media_type=OCI_MANIFEST, config_type=OCI_CONFIG,
                        layer_type=OCI_LAYER, layer_salt="B"),
    )
    l_children = (
        _image_manifest("L-amd64", media_type=DOCKER_MANIFEST_V2, config_type=DOCKER_CONFIG,
                        layer_type=DOCKER_LAYER, layer_salt="L"),
        _image_manifest("L-arm64", media_type=DOCKER_MANIFEST_V2, config_type=DOCKER_CONFIG,
                        layer_type=DOCKER_LAYER, layer_salt="L"),
    )
    s_manifest = _image_manifest("S", media_type=OCI_MANIFEST, config_type=OCI_CONFIG,
                                 layer_type=OCI_LAYER, layer_salt="S")

    a_text = _index("A", a_children, media_type=OCI_INDEX, child_type=OCI_MANIFEST)
    b_text = _index("B", b_children, media_type=OCI_INDEX, child_type=OCI_MANIFEST)
    l_text = _index("L", l_children, media_type=DOCKER_MANIFEST_LIST, child_type=DOCKER_MANIFEST_V2)

    images = {
        "A": TestImage("A", a_text, OCI_INDEX, tuple(c.digest for c in a_children),
                       _child_manifests=a_children),
        "B": TestImage("B", b_text, OCI_INDEX, tuple(c.digest for c in b_children),
                       _child_manifests=b_children),
        "S": TestImage("S", s_manifest.text, OCI_MANIFEST, (), _child_manifests=(s_manifest,)),
        "L": TestImage("L", l_text, DOCKER_MANIFEST_LIST, tuple(c.digest for c in l_children),
                       _child_manifests=l_children),
        "A_nl": TestImage("A_nl", a_text + "\n", OCI_INDEX, tuple(c.digest for c in a_children),
                          trailing_newline=True, _child_manifests=a_children),
    }
    return images


def manifest_for(image: TestImage) -> Optional[Manifest]:
    """The single underlying manifest of a non-index image (``S``), else ``None``."""
    if not image.is_index and image.child_manifests():
        return image.child_manifests()[0]
    return None
