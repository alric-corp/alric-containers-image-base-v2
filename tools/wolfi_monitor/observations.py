"""Temporal order of repeated observations of one source.

Each record of a collection is one observation of a source: a withdrawal list
(by URL), the Announcements page (by URL), a notice (by number), the APKINDEX
of one architecture, the published key (by URL) or the recipe tree of
``wolfi-dev/os``. A GET record carries the instants the collector measured,
``started_at`` and ``finished_at`` in UTC. A declared copy (``registrar``)
carries only the instant the operator declared, which this tool never
observed. ``report.load_collections`` refuses a GET record whose instants are
missing or invalid, so every window used here is a measured one.

When several observations of the same source are combined, these rules apply:

- If every observation read the same bytes, they agree and the order does not
  matter.
- Otherwise the order must be shown. The current observation is the one whose
  window starts after every other window has ended. A failure is superseded
  only by a success shown to be later, and a success never hides a later
  failure.
- Overlapping windows, or a declared copy among observations that disagree,
  leave the order unshown, and the source is inconclusive.

Earlier observations stay in the report as history and never stand as proof
of a current read. The order of the ``--coleta`` arguments never matters,
because every choice below is made on the instants and on a sort key that does
not depend on the input order.
"""
import datetime

READ = ('ok', 'declared')  # observed by GET, or a declared local copy
STATE_READ, STATE_FAILED, STATE_UNORDERED = 'read', 'failed', 'unordered'
_EPOCH = datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)


def parse_instant(text):
    """The UTC instant of an ISO 8601 text with an explicit zero offset, or None."""
    if not isinstance(text, str) or not text:
        return None
    try:
        value = datetime.datetime.fromisoformat(text[:-1] + '+00:00' if text.endswith('Z') else text)
    except ValueError:
        return None
    if value.tzinfo is None or value.utcoffset() != datetime.timedelta(0):
        return None
    return value


def window(record):
    """``(start, end)`` measured by the collector for a GET record, or None for a declared copy."""
    if record.get('method') != 'GET':
        return None
    return parse_instant(record.get('started_at')), parse_instant(record.get('finished_at'))


def sort_key(item):
    """Sort key independent of the input order: observed first by end and start, then content and label."""
    base, _, record = item
    measured = window(record)
    start, end = measured if measured else (_EPOCH, _EPOCH)
    return (measured is not None, end, start, record.get('sha256') or '', record['label'], str(base))


def _public(item, role, collection_ids):
    base, _, record = item
    entry = {'collection': collection_ids.get(base), 'label': record['label'], 'outcome': record['outcome'],
             'role': role}
    for name in ('sha256', 'started_at', 'finished_at', 'obtained_at_declared'):
        if record.get(name):
            entry[name] = record[name]
    return entry


def resolve(items, collection_ids=None):
    """Resolve the observations ``(base, position, record)`` of one source.

    Returns a dict with:

    - ``state``: ``read``, ``failed`` or ``unordered``;
    - ``current``: the observation that stands for the source now, or None when
      the order is unshown;
    - ``reason``: why the order is unshown, or None;
    - ``observations``: every observation with its role. The roles are
      ``current``, ``same_content`` (agrees with the current one),
      ``superseded`` (a failure followed by a later success), ``earlier``
      (history, not proof of a current read) and ``unordered``.
    """
    ids = collection_ids or {}
    ordered = sorted(items, key=sort_key)
    reads = [i for i in ordered if i[2]['outcome'] in READ]
    failures = [i for i in ordered if i[2]['outcome'] not in READ]
    contents = {i[2].get('sha256') for i in reads}
    if not reads:
        current = ordered[-1]
        roles = [(i, 'current' if i is current else 'earlier') for i in reversed(ordered)]
        return {'state': STATE_FAILED, 'current': current, 'reason': None,
                'observations': [_public(i, r, ids) for i, r in roles]}
    if not failures and len(contents) == 1:
        current = reads[-1]  # the latest observed read, or a declared copy when there is no other
        roles = [(i, 'current' if i is current else 'same_content') for i in reversed(ordered)]
        return {'state': STATE_READ, 'current': current, 'reason': None,
                'observations': [_public(i, r, ids) for i, r in roles]}
    if any(window(i[2]) is None for i in ordered):
        reason = 'cópia declarada entre leituras que divergem: o instante declarado não é observado'
        return _unordered(ordered, reason, ids)
    latest = ordered[-1]
    start = window(latest[2])[0]
    if any(window(i[2])[1] >= start for i in ordered if i is not latest):
        return _unordered(ordered, 'janelas de leitura sobrepostas', ids)
    state = STATE_READ if latest[2]['outcome'] in READ else STATE_FAILED
    roles = []
    for item in reversed(ordered):
        if item is latest:
            roles.append((item, 'current'))
        elif state == STATE_READ and item[2]['outcome'] not in READ:
            roles.append((item, 'superseded'))
        else:
            roles.append((item, 'earlier'))
    return {'state': state, 'current': latest, 'reason': None,
            'observations': [_public(i, r, ids) for i, r in roles]}


def _unordered(ordered, reason, ids):
    return {'state': STATE_UNORDERED, 'current': None, 'reason': reason,
            'observations': [_public(i, 'unordered', ids) for i in reversed(ordered)]}


def summary(kind, source, result):
    """The public form of one resolution, for the report."""
    current = result['current']
    return {'kind': kind, 'source': source, 'state': result['state'],
            'current': current[2]['label'] if current is not None else None,
            'reason': result['reason'], 'observations': result['observations']}
