"""Version-pinned persistence and lifecycle selectors for the KI-27 writer."""
from dataclasses import asdict
from hashlib import sha256
import json

from distroless_factory.adapters.s3_receipts import _Call
from distroless_factory.lifecycle.hom_promotion import require
from distroless_factory.lifecycle.hom_retention import (
    EXPIRATION_TAG, EXPIRE_PREFIXES, LEDGER_PREFIX, RECORD_DAYS, Retention,
)

from storage import aws_code, canonical, optional

KEEP_TAG = 'factory-hom-keep'
EXPIRE_ECR = EXPIRATION_TAG + '-'
S3_TAG = {'Key': EXPIRATION_TAG, 'Value': 'v1'}


def binding(body, version):
    return [version, sha256(body).hexdigest()]


def s3_rules():
    rules = []
    for prefix in EXPIRE_PREFIXES:
        name = prefix.split('/')[2]
        rules.extend((
            {'ID': f'hom-retire-{name}', 'Status': 'Enabled',
             'Filter': {'And': {'Prefix': prefix, 'Tags': [S3_TAG]}},
             'Expiration': {'Days': RECORD_DAYS},
             'NoncurrentVersionExpiration': {'NoncurrentDays': RECORD_DAYS}},
            {'ID': f'hom-retire-markers-{name}', 'Status': 'Enabled', 'Filter': {'Prefix': prefix},
             'Expiration': {'ExpiredObjectDeleteMarker': True}},
        ))
    return rules


def ecr_rules():
    return {'rules': [{'rulePriority': 1, 'description': 'HOM permanently retired manifests',
                      'selection': {'tagStatus': 'tagged', 'tagPrefixList': [EXPIRE_ECR],
                                    'countType': 'sinceImagePushed', 'countUnit': 'days', 'countNumber': 1},
                      'action': {'type': 'expire'}}]}


class RetentionLedger:
    def __init__(self, transport):
        self.transport = transport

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


def tag_manifest(writer, reader, account, repo, digest, *, expire):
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
    try:
        writer.put_image(registryId=account, repositoryName=repo, imageDigest=digest, imageTag=tag,
                         imageManifest=data, imageManifestMediaType=json.loads(data)['mediaType'])
    except Exception as exc:
        if aws_code(exc) not in ('ImageAlreadyExistsException', 'ImageTagAlreadyExistsException'):
            raise
    observed = _image(reader, account, repo, {'imageTag': tag})
    if not (observed and observed['imageDigest'] == digest):
        if expire and observed is None and _image(reader, account, repo, {'imageDigest': digest}) is None:
            return
        raise RuntimeError('ECR retention tag was not independently confirmed')


def tag_record(writer, reader, scope, transport, key, expected):
    require(key.startswith(EXPIRE_PREFIXES), 'HOM lifecycle cannot tag this namespace')
    version, digest = expected
    versions = _Call('tag_record', transport).enumerate(key)
    original = [item for item in versions if not item.is_delete_marker]
    require(all(item.key == key and item.version_id != 'null' for item in versions)
            and len(versions) <= 2 and len(original) <= 1
            and sum(item.is_delete_marker for item in versions) <= 1
            and all(item.version_id == version for item in original), 'S3 authorized history has an unexpected version')
    if not original or len(versions) != 1:
        return  # already expiring under this permanently fenced, version-bound signal
    params = dict(scope, Key=key, VersionId=version)
    before = reader.get_object_tagging(**params)
    require(before['VersionId'] == version and before['TagSet'] in ([], [S3_TAG]), 'unexpected S3 historical tags')
    if before['TagSet']:
        return
    require(binding(transport.get_version(key, version), version) == [version, digest],
            'retirement version contents do not match the signal')
    writer.put_object_tagging(**params, Tagging={'TagSet': [S3_TAG]})
    after = reader.get_object_tagging(**params)
    if after.get('VersionId') != version or after.get('TagSet') != [S3_TAG]:
        raise RuntimeError('S3 retirement tag was not independently confirmed')
