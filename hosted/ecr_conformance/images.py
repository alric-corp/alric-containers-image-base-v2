"""The deterministic test images of CL-13 §11.2 for the KI-10 hosted ECR conformance.

Bytes are fixed within a validated window. Calling build(None) preserves the historical offline
vectors; the harness always passes its window (Owner A+U1, #21/6689092637):

* **A** — an OCI image index with two OCI image manifests (``linux/amd64`` and ``linux/arm64``), each
  with a minimal JSON config and one layer, a gzip of a tar of one file, with the right ``diff_ids``;
* **B** — the same structure with other layers, and so other digests;
* **S** — a single OCI image manifest, the candidate that is not an index;
* **A-nl** — the bytes of the index of A with a final line feed, only for K-11 (same children as A);
* **L** — optional: a Docker manifest list of two Docker V2 manifests, the second index type. No case
  of §11.3 uploads it; it is generated and pinned so a later case can.

Determinism does not depend on the interpreter: the tar header comes from ``TarInfo.tobuf`` in the
USTAR format with ``mtime``, ``uid`` and ``gid`` 0, empty owner names and mode 0644; the gzip member
is written by hand as one *stored* deflate block (RFC 1951 §3.2.4, RFC 1952), with ``MTIME`` 0 and OS
255, so no zlib version or level can change a byte. ``zlib.crc32`` is only the checksum. Every JSON
document is serialised with fixed key order, no whitespace and ASCII only. Imports only the stdlib.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import struct
import tarfile
import zlib
from dataclasses import dataclass

OCI_INDEX = 'application/vnd.oci.image.index.v1+json'
OCI_MANIFEST = 'application/vnd.oci.image.manifest.v1+json'
OCI_CONFIG = 'application/vnd.oci.image.config.v1+json'
OCI_LAYER = 'application/vnd.oci.image.layer.v1.tar+gzip'
DOCKER_LIST = 'application/vnd.docker.distribution.manifest.list.v2+json'
DOCKER_MANIFEST = 'application/vnd.docker.distribution.manifest.v2+json'
DOCKER_CONFIG = 'application/vnd.docker.container.image.v1+json'
DOCKER_LAYER = 'application/vnd.docker.image.rootfs.diff.tar.gzip'

PLATFORMS = ('amd64', 'arm64')  # architectures, all on os linux
NAMES = ('A', 'B', 'S', 'A-nl', 'L')
WINDOW_PATTERN = re.compile(r'[a-z0-9][a-z0-9-]{2,62}')


def sha256_digest(data: bytes) -> str:
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def _json(document) -> bytes:
    return json.dumps(document, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def tar_one_file(name: str, content: bytes) -> bytes:
    """A tar of one regular file, with a fixed USTAR header and no record padding."""
    info = tarfile.TarInfo(name)
    info.size = len(content)
    info.mtime = 0
    info.mode = 0o644
    info.uid = info.gid = 0
    info.uname = info.gname = ''
    info.type = tarfile.REGTYPE
    header = info.tobuf(format=tarfile.USTAR_FORMAT, encoding='utf-8', errors='strict')
    padding = b'\0' * (-len(content) % tarfile.BLOCKSIZE)
    return header + content + padding + b'\0' * (2 * tarfile.BLOCKSIZE)


def gzip_stored(data: bytes) -> bytes:
    """A gzip member with one stored (uncompressed) deflate block: the same bytes on any zlib."""
    if len(data) > 0xFFFF:
        raise ValueError('a single stored block holds at most 65535 bytes')
    header = b'\x1f\x8b\x08\x00' + b'\x00\x00\x00\x00' + b'\x00\xff'  # ID, CM=8, FLG=0, MTIME=0, XFL=0, OS=255
    block = b'\x01' + struct.pack('<HH', len(data), len(data) ^ 0xFFFF) + data  # BFINAL=1, BTYPE=00
    trailer = struct.pack('<II', zlib.crc32(data) & 0xFFFFFFFF, len(data))
    return header + block + trailer


@dataclass(frozen=True)
class Blob:
    """A config or a layer, uploaded through the layer API of the ECR."""

    media_type: str
    data: bytes

    @property
    def digest(self) -> str:
        return sha256_digest(self.data)

    @property
    def size(self) -> int:
        return len(self.data)

    def descriptor(self) -> dict:
        return {'mediaType': self.media_type, 'digest': self.digest, 'size': self.size}


@dataclass(frozen=True)
class Manifest:
    """A manifest or an index, sent by PutImage as exactly ``text``."""

    media_type: str
    text: str

    @property
    def data(self) -> bytes:
        return self.text.encode('utf-8')

    @property
    def digest(self) -> str:
        return sha256_digest(self.data)

    @property
    def size(self) -> int:
        return len(self.data)


@dataclass(frozen=True)
class ConformanceImage:
    """One test image: its top manifest, the child manifests it references and every blob."""

    name: str
    top: Manifest
    children: tuple[Manifest, ...]
    blobs: tuple[Blob, ...]

    @property
    def digest(self) -> str:
        return self.top.digest

    @property
    def is_index(self) -> bool:
        return self.top.media_type in (OCI_INDEX, DOCKER_LIST)


def _layer(image: str, architecture: str, layer_type: str, window: str | None = None) -> tuple[Blob, str]:
    """The layer of one platform of one image, and the ``diff_id`` of its uncompressed tar."""
    content = f'KI-10 conformance test image {image}, linux/{architecture}\n'.encode('ascii')
    if window is not None:
        content += f'KI-10 window {window}\n'.encode('ascii')
    archive = tar_one_file(f'ki10/{image}-{architecture}.txt', content)
    return Blob(layer_type, gzip_stored(archive)), sha256_digest(archive)


def _image_manifest(image: str, architecture: str, *, docker: bool = False,
                    window: str | None = None) -> tuple[Manifest, tuple[Blob, ...]]:
    layer_type, config_type, manifest_type = ((DOCKER_LAYER, DOCKER_CONFIG, DOCKER_MANIFEST) if docker
                                              else (OCI_LAYER, OCI_CONFIG, OCI_MANIFEST))
    layer, diff_id = _layer(image, architecture, layer_type, window)
    config = Blob(config_type, _json({'architecture': architecture, 'os': 'linux',
                                      'rootfs': {'type': 'layers', 'diff_ids': [diff_id]}}))
    manifest = Manifest(manifest_type, _json({'schemaVersion': 2, 'mediaType': manifest_type,
                                              'config': config.descriptor(), 'layers': [layer.descriptor()]})
                        .decode('ascii'))
    return manifest, (config, layer)


def _index(image: str, *, docker: bool = False, window: str | None = None) -> ConformanceImage:
    children, blobs, entries = [], [], []
    for architecture in PLATFORMS:
        manifest, manifest_blobs = _image_manifest(image, architecture, docker=docker, window=window)
        children.append(manifest)
        blobs.extend(manifest_blobs)
        entries.append({'mediaType': manifest.media_type, 'digest': manifest.digest, 'size': manifest.size,
                        'platform': {'architecture': architecture, 'os': 'linux'}})
    index_type = DOCKER_LIST if docker else OCI_INDEX
    top = Manifest(index_type, _json({'schemaVersion': 2, 'mediaType': index_type, 'manifests': entries})
                   .decode('ascii'))
    return ConformanceImage(image, top, tuple(children), tuple(blobs))


def build(window: str | None = None) -> dict[str, ConformanceImage]:
    """Fixed bytes within a validated window (Owner A+U1, #21/6689092637).

    None preserves the historical vectors for offline consumers; the harness
    always supplies its window. This namespaces content, not writers or ownership.
    """
    if window is not None and (type(window) is not str or WINDOW_PATTERN.fullmatch(window) is None):
        raise ValueError('window must match ' + WINDOW_PATTERN.pattern)
    a = _index('A', window=window)
    single, single_blobs = _image_manifest('S', 'amd64', window=window)
    return {
        'A': a,
        'B': _index('B', window=window),
        'S': ConformanceImage('S', single, (), single_blobs),
        'A-nl': ConformanceImage('A-nl', Manifest(OCI_INDEX, a.top.text + '\n'), a.children, a.blobs),
        'L': _index('L', docker=True, window=window),
    }


def absent_digest(label: str) -> str:
    """A digest no test image has: the SHA-256 of a fixed text, for K-13."""
    return sha256_digest(f'KI-10 absent digest {label}'.encode('ascii'))


def readable(data: bytes) -> io.BytesIO:
    """The bytes as a file object, for the tests that read a layer back with ``tarfile`` and ``gzip``."""
    return io.BytesIO(data)
