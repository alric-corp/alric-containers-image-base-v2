"""Copy the exact Factory OCI closure, including Sigstore bundles of every signed subject."""
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re

from prefetch_candidate import ACCEPTED_MEDIA_TYPES, INDEX_MEDIA_TYPES, MANIFEST_MEDIA_TYPES, Prefetcher
from publish_ecr import EcrPublisher, _error_code
from distroless_factory.lifecycle.hom_promotion import require

_DIGEST = re.compile(r'sha256:[0-9a-f]{64}')


def sha(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def _digest(value):
    require(isinstance(value, str) and _DIGEST.fullmatch(value), 'invalid OCI digest')
    return value


@dataclass(frozen=True)
class Closure:
    index: str
    children: tuple
    referrers: tuple  # (subject, active referrers), including signatures of other referrers
    blobs: tuple

    def manifests(self):
        edges = dict(self.referrers)
        ordered = [*self.children, self.index]
        visited = set(ordered)
        for subject in ordered:
            for ref in edges.get(subject, ()):
                require(ref not in visited, 'OCI manifest has duplicate or cyclic parentage')
                ordered.append(ref)
                visited.add(ref)
        require(visited == set(edges), 'OCI graph contains an unreachable manifest')
        return tuple(ordered)


class ClosureReader(Prefetcher):
    """Each fetch uses an empty directory. No prior bytes or DEV view can satisfy a HOM read."""

    def _manifest_text(self, digest):
        digest = _digest(digest)
        page = self.client.batch_get_image(imageIds=[{'imageDigest': digest}],
                                           acceptedMediaTypes=list(ACCEPTED_MEDIA_TYPES), **self._ids())
        images = page.get('images')
        require(isinstance(images, list) and len(images) == 1 and not page.get('failures'),
                'ECR did not return exactly one manifest')
        image = images[0]
        require(image.get('registryId') == self.registry_id and image.get('repositoryName') == self.repository
                and image.get('imageId', {}).get('imageDigest') == digest,
                'ECR manifest belongs to another repository or digest')
        body = image.get('imageManifest')
        require(isinstance(body, str) and sha(body.encode('utf-8')) == digest, 'ECR manifest digest differs')
        return body

    def _layer(self, digest):
        return super()._layer(_digest(digest))

    def _referrer_digests(self, subject_digest):
        digests, tokens, params = set(), set(), self._ids()
        while True:
            page = self.client.list_image_referrers(subjectId={'imageDigest': subject_digest}, **params)
            entries = page.get('referrers')
            require(isinstance(entries, list), 'incomplete ECR referrer inventory')
            for entry in entries:
                digest = _digest(entry['digest'])
                require(digest not in digests, 'duplicate referrer in ECR listing')
                digests.add(digest)
            token = page.get('nextToken')
            if token is None:
                break
            require(isinstance(token, str) and token and token not in tokens, 'invalid referrer pagination')
            tokens.add(token)
            params['nextToken'] = token
        self.refs[subject_digest] = tuple(sorted(digests))
        return self.refs[subject_digest]

    def collect(self, index):
        self.layout.mkdir(parents=True, exist_ok=False)
        self.refs = {}
        self.fetch(_digest(index))
        roots = set(self.refs)
        require(all(self.refs.values()), 'required signature or attestation referrer is absent')
        queue = list(roots)
        for subject in queue:
            for ref in self.refs[subject]:
                if ref not in self.refs:
                    self._fetch_referrers(ref)
                    queue.append(ref)
        index_doc = json.loads(content(self.layout, index))
        children, blobs, platforms = [], set(), set()

        def descriptor(item):
            digest = _digest(item['digest'])
            path = self.blobs / digest[7:]
            size = item.get('size')
            require(type(size) is int and size >= 0 and path.stat().st_size == size
                    and isinstance(item.get('mediaType'), str) and not item.get('urls'),
                    'OCI descriptor size, media type or location is unsupported')
            return digest

        def read_manifest(digest):
            doc = json.loads(content(self.layout, digest))
            require(doc.get('schemaVersion') == 2 and doc.get('mediaType') in MANIFEST_MEDIA_TYPES
                    and isinstance(doc.get('layers'), list), 'unsupported OCI manifest')
            blobs.update(descriptor(item) for item in (doc['config'], *doc['layers']))
            return doc

        require(index_doc.get('schemaVersion') == 2 and index_doc.get('mediaType') in INDEX_MEDIA_TYPES,
                'unsupported OCI index')
        for desc in index_doc['manifests']:
            child = descriptor(desc)
            platform = desc['platform']
            name = (platform['os'], platform['architecture'])
            require(name not in platforms and child not in children, 'ambiguous OCI platform')
            platforms.add(name)
            children.append(child)
            require(read_manifest(child)['mediaType'] == desc['mediaType'], 'child media type disagrees')
        require(platforms == {('linux', 'amd64'), ('linux', 'arm64')}, 'expected both Factory platforms')
        for subject, referrers in self.refs.items():
            for ref in referrers:
                doc = read_manifest(ref)
                require(descriptor(doc['subject']) == subject and doc['subject']['mediaType'] ==
                        json.loads(content(self.layout, subject))['mediaType'], 'referrer binds another subject')
        require(roots == {index, *children}, 'incomplete subject inventory')
        result = Closure(index, tuple(children), tuple(sorted(self.refs.items())), tuple(sorted(blobs)))
        result.manifests()  # validate the traversal before it can enter a frozen plan
        return result


def content(layout, digest):
    data = (Path(layout) / 'blobs' / 'sha256' / _digest(digest)[7:]).read_bytes()
    require(sha(data) == digest, 'OCI layout bytes differ from frozen digest')
    return data


def publish(client, account, repository, layout, closure):
    writer = EcrPublisher(client, account, repository)
    for digest in closure.blobs:
        writer._upload_blob(digest, content(layout, digest))
    for digest in closure.manifests():
        data = content(layout, digest)
        try:
            writer._put_manifest(digest, json.loads(data)['mediaType'], data)
        except Exception as error:
            if _error_code(error) != 'ImageAlreadyExistsException':
                raise
    # A separate ClosureReader downloads the destination graph through its own identity.
