"""Version-pinned persistence and lifecycle selectors for the KI-27 writer."""
from dataclasses import asdict
from hashlib import sha256
import json

from distroless_factory.adapters.s3_receipts import _Call
from distroless_factory.lifecycle.hom_promotion import require
from distroless_factory.lifecycle.hom_retention import (
    EXPIRATION_TAG, EXPIRE_PREFIXES, LEDGER_PREFIX, Retention,
)

from storage import aws_code, canonical, optional

KEEP_TAG = 'factory-hom-keep'
EXPIRE_ECR = EXPIRATION_TAG + '-'


def binding(body, version):
    return [version, sha256(body).hexdigest()]


def ecr_rules():
    return {'rules': [{'rulePriority': 1, 'description': 'HOM permanently retired manifests',
                      'selection': {'tagStatus': 'tagged', 'tagPrefixList': [EXPIRE_ECR],
                                    'countType': 'sinceImagePushed', 'countUnit': 'days', 'countNumber': 1},
                      'action': {'type': 'expire'}}]}


class RetentionLedger:
    def __init__(self, transport, *, before_write=lambda: None):
        self.transport = transport
        self.before_write = before_write

    def _versions(self, prefix):
        versions = _Call('hom_retention', self.transport).enumerate(prefix)
        require(all(not ver.is_delete_marker and ver.version_id != 'null' for ver in versions)
                and len({ver.key for ver in versions}) == len(versions),
                'ambiguous HOM retention record history')
        return sorted(versions, key=lambda ver: ver.key)

    def _read(self, version):
        data = self.transport.get_version(version.key, version.version_id)
        require(isinstance(data, bytes), 'HOM retention record body is missing')
        return data

    def load(self):
        snapshot = Retention()
        for sequence, version in enumerate(self._versions(LEDGER_PREFIX), 1):
            require(version.key == LEDGER_PREFIX + f'{sequence:016d}.json',
                    'HOM retention ledger sequence has a gap or invalid key')
            raw = self._read(version)
            event = json.loads(raw)
            require(isinstance(event, dict) and set(event) == {'kind', 'body'} and canonical(event) == raw,
                    'HOM retention ledger event is malformed')
            snapshot.apply(event)
        return snapshot

    def append(self, reader, before, kind, body):
        event = {'kind': kind, 'body': body}
        before.apply(event)  # validate before writing
        raw = canonical(event)
        key = LEDGER_PREFIX + f'{before.sequence:016d}.json'
        # Any uncertainty after a write retains the existing promotion lock.
        self.before_write()
        version = self.transport.put_if_absent(key, raw)
        try:
            observed = reader._versions(key)
            require(isinstance(version, str) and len(observed) == 1 and observed[0].key == key
                    and observed[0].version_id == version and reader._read(observed[0]) == raw,
                    'ambiguous HOM retention ledger read-back')
        except Exception as exc:
            raise RuntimeError('HOM retention ledger append was not independently confirmed') from exc

    def objects(self, keys):
        result = {}
        for key in keys:
            require(key.startswith(EXPIRE_PREFIXES), 'HOM retirement is outside the historical namespaces')
            versions = self._versions(key)
            require(len(versions) == 1 and versions[0].key == key,
                    'retained evidence is absent or ambiguous')
            result[key] = binding(self._read(versions[0]), versions[0].version_id)
        return result

    def reserve(self, reader, before, item):
        self.append(reader, before, 'reserve', asdict(item))


def _image(client, account, repository, image_id):
    reply = optional(client.describe_images, 'ImageNotFoundException', registryId=account,
                     repositoryName=repository, imageIds=[image_id])
    if reply is None:
        return None
    details = reply['imageDetails']
    require(len(details) == 1 and not reply.get('nextToken'), 'ambiguous ECR retention tag read-back')
    image = details[0]
    require(image['repositoryName'] == repository and image['registryId'] == account
            and (image.get('imageDigest') == image_id['imageDigest'] if 'imageDigest' in image_id
                 else image_id['imageTag'] in image.get('imageTags', ())), 'ECR retention tag binds another repository or digest')
    return image


def assert_kept(reader, account, repo, digest):
    image = _image(reader, account, repo, {'imageDigest': digest})
    tags = () if image is None else image.get('imageTags', ())
    require(KEEP_TAG + '-' + digest[7:] in tags and not any(t.startswith(EXPIRE_ECR) for t in tags),
            'HOM retained manifest has a missing or contradictory mark')


def tag_manifest(writer, reader, account, repo, digest, *, expire, before_write=lambda: None):
    tag = (EXPIRE_ECR if expire else KEEP_TAG + '-') + digest[7:]
    current = _image(reader, account, repo, {'imageDigest': digest})
    if current is None and expire:
        return  # already collected by the authorized lifecycle
    require(current is not None, 'retained ECR manifest is missing')
    tags = current.get('imageTags', ())
    if not expire:
        require(not any(existing.startswith(EXPIRE_ECR) for existing in tags),
                'ECR manifest already carries an expiration selector')
    if tag in tags:
        return
    response = reader.batch_get_image(registryId=account, repositoryName=repo, imageIds=[{'imageDigest': digest}])
    images = response.get('images', [])
    require(len(images) == 1 and not response.get('failures'), 'ECR retention manifest read is incomplete')
    image = images[0]
    data = image['imageManifest']
    require(image['registryId'] == account and image['repositoryName'] == repo
            and image['imageId']['imageDigest'] == digest
            and 'sha256:' + sha256(data.encode()).hexdigest() == digest, 'ECR retirement digest differs')
    embedded = json.loads(data).get('mediaType')
    media = image.get('imageManifestMediaType', embedded)
    require(media in ('application/vnd.oci.image.index.v1+json', 'application/vnd.oci.image.manifest.v1+json')
            and embedded in (None, media), 'ECR manifest media type is absent or inconsistent')
    before_write()
    try:
        writer.put_image(registryId=account, repositoryName=repo, imageDigest=digest, imageTag=tag,
                         imageManifest=data, imageManifestMediaType=media)
    except Exception as exc:
        if aws_code(exc) not in ('ImageAlreadyExistsException', 'ImageTagAlreadyExistsException'):
            raise
    observed = _image(reader, account, repo, {'imageTag': tag})
    if not (observed and observed['imageDigest'] == digest):
        if expire and observed is None and _image(reader, account, repo, {'imageDigest': digest}) is None:
            return
        raise RuntimeError('ECR retention tag was not independently confirmed')
