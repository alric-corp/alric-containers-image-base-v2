"""Version-pinned persistence and lifecycle selectors for the KI-27 writer."""
from dataclasses import asdict
from datetime import datetime, timedelta
from email.utils import parsedate_to_datetime
from hashlib import sha256
import json

from distroless_factory.adapters.s3_receipts import _Call
from distroless_factory.lifecycle.hom_promotion import PromotionHold, require
from distroless_factory.lifecycle.hom_retention import (
    EXPIRATION_TAG, EXPIRE_PREFIXES, LEDGER_PREFIX, RECORD_DAYS, Retention,
)

from storage import aws_code, canonical, optional

KEEP_TAG = 'factory-hom-keep'
EXPIRE_ECR = EXPIRATION_TAG + '-'
R3_PROFILE = 'D59-R3-v1'
MATURE_TAG = {'Key': EXPIRATION_TAG, 'Value': 'r3-mature-v1'}


def s3_rules():
    return [{'ID': 'hom-r3-mature-' + prefix.split('/')[2], 'Status': 'Enabled',
             'Filter': {'And': {'Prefix': prefix, 'Tags': [MATURE_TAG.copy()]}},
             'Expiration': {'Days': 1}, 'NoncurrentVersionExpiration': {'NoncurrentDays': 1}}
            for prefix in sorted(EXPIRE_PREFIXES)]


def binding(body, version):
    return [version, sha256(body).hexdigest()]


def ecr_rules():
    return {'rules': [{'rulePriority': 1, 'description': 'HOM permanently retired manifests',
                      'selection': {'tagStatus': 'tagged', 'tagPrefixList': [EXPIRE_ECR],
                                    'countType': 'sinceImagePushed', 'countUnit': 'days', 'countNumber': 1},
                      'action': {'type': 'expire'}}]}


class RetentionLedger:
    def __init__(self, transport, *, s3=None, scope=None, before_write=lambda: None):
        self.transport = transport
        self.s3 = s3
        self.scope = scope
        self.before_write = before_write

    @classmethod
    def for_endpoint(cls, endpoint, *, before_write=lambda: None):
        return cls(endpoint.transport, s3=endpoint.s3,
                   scope={'Bucket': endpoint.config.records.bucket, 'ExpectedBucketOwner': endpoint.config.account},
                   before_write=before_write)

    def _times(self, key, version_id):
        require(self.s3 is not None and self.scope is not None, 'HOM maturity requires S3 server timestamps')
        head = self.s3.head_object(Key=key, VersionId=version_id, **self.scope)
        modified = head.get('LastModified')
        date = head.get('ResponseMetadata', {}).get('HTTPHeaders', {}).get('date')
        require(head.get('VersionId') == version_id and isinstance(modified, datetime)
                and modified.utcoffset() is not None and isinstance(date, str), 'unbound S3 version timestamp')
        try:
            observed = parsedate_to_datetime(date)
        except (TypeError, ValueError, OverflowError) as error:
            raise PromotionHold('invalid S3 server date') from error
        require(observed.utcoffset() is not None and observed >= modified, 'inconsistent S3 server timestamps')
        return modified, observed

    def maturity(self, snapshot, release, written=None):
        require(release in snapshot.retired, 'missing HOM retirement event')
        key = LEDGER_PREFIX + f'{snapshot.retirement_sequences[release]:016d}.json'
        versions = self._versions(key)
        require(len(versions) == 1 and versions[0].key == key, 'missing retirement source version')
        version, = versions
        raw = self._read(version)
        require(raw == canonical({'kind': 'retire', 'body': snapshot.retired[release]}),
                'retirement event does not match sealed release')
        modified, observed = self._times(key, version.version_id)
        if written is not None:
            observed, _ = self._times(written.key, written.version_id)
        if observed - modified < timedelta(days=RECORD_DAYS):
            return None
        return {'release': release, 'retirement': [key, *binding(raw, version.version_id)]}

    def _check_maturity(self, snapshot, event, written):
        if event['kind'] == 'records_mature':
            body = event['body']
            require(isinstance(body, dict) and isinstance(body.get('release'), str)
                    and self.maturity(snapshot, body['release'], written) == body,
                    'unproven HOM record maturity at journal commit')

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
            self._check_maturity(snapshot, event, version)
            snapshot.apply(event)
        return snapshot

    def load_for(self, foundation):
        snapshot = self.load()
        require(not snapshot.matured or foundation.get('retention_profile') == R3_PROFILE,
                'HOM retention profile cannot downgrade after maturity')
        return snapshot

    def append(self, reader, before, kind, body):
        event = {'kind': kind, 'body': body}
        reader._check_maturity(before, event, None)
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
            reader._check_maturity(before, event, observed[0])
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


def version_tags(reader, key, version):
    response = reader.s3.get_object_tagging(Key=key, VersionId=version, **reader.scope)
    require(response.get('VersionId') == version and response.get('TagSet') in ([], [MATURE_TAG]),
            'unexpected HOM version or retirement tags')
    return response['TagSet']


def mark_mature(writer, reader, key, bound):
    # A previous authorized PUT may already have caused the exact version to become noncurrent or expire.
    require(key.startswith(EXPIRE_PREFIXES), 'HOM record outside retirement namespaces')
    versions = _Call('hom_retirement', reader.transport).enumerate(key)
    objects = [v for v in versions if not v.is_delete_marker]
    markers = [v for v in versions if v.is_delete_marker]
    require(all(v.key == key and v.version_id not in ('', 'null') for v in versions)
            and len(markers) <= 1 and len(objects) <= 1 and all(v.version_id == bound[0] for v in objects),
            'unexpected version after HOM record maturity')
    if not objects:
        return
    version, = objects
    require(binding(reader._read(version), version.version_id) == bound, 'mature HOM record contents differ')
    tags = version_tags(reader, key, version.version_id)
    if tags:
        return
    require(not markers, 'HOM record became noncurrent before its retirement mark')
    writer.before_write()
    writer.s3.put_object_tagging(Key=key, VersionId=version.version_id, Tagging={'TagSet': [MATURE_TAG.copy()]},
                                 **writer.scope)
    try:
        require(version_tags(reader, key, version.version_id) == [MATURE_TAG], 'HOM retirement mark not confirmed')
    except Exception as error:
        raise RuntimeError('HOM retirement mark was not independently confirmed') from error


def reconcile_records(snapshot, writer, reader, *, artifacts):
    """Run only inside the authorized recovery lock after independent whole-release admission."""
    # Reject a premature tag or missing original before authorizing any additional release.
    for operation, records in snapshot.completed.items():
        if snapshot.reserved[operation].release not in snapshot.matured:
            require(reader.objects(records) == records, 'unmatured HOM records changed')
            for key, (version, _) in records.items():
                require(not version_tags(reader, key, version), 'premature HOM retirement tag')
    for release, signal in snapshot.retired.items():
        # A single-unit recovery grant cannot arm objects of another (or a larger) release.
        if release in snapshot.failed or set(snapshot.reserved[signal['operation']].indexes) != set(artifacts):
            continue
        if release not in snapshot.matured:
            body = reader.maturity(snapshot, release)
            if body is None:
                continue
            writer.append(reader, snapshot, 'records_mature', body)
        for key, bound in signal['records'].items():
            mark_mature(writer, reader, key, bound)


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
