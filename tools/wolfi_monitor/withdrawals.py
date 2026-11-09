"""Announced withdrawal lists and the Discussions pages that publish them.

A list is a text attachment of a monthly removal notice, with one APK file
name per line, ``<name>-<version>-r<N>.apk``, and no architecture (Wolfi
Discussions #78740 and #78775, reproduced in KI-13 on 16,372 lines). Matching is by exact file
name, rebuilt from the lock as ``{name}-{version}.apk``, so no line is split
into name and version to decide a hit.

A line that is not an exact file name is never ignored and never read as
"no risk": if a locked package name is a hyphen prefix of it (every APK name
is), that package is inconclusive. A line that is not a single token at all
leaves the whole list partially read.
"""
import html.parser
import re

EXACT = re.compile(r'^(?P<name>[^\s/]+)-(?P<version>[0-9][^\s/-]*-r[0-9]+)\.apk$')
TOKEN = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]*$')
ATTACHMENT = re.compile(r'https://github\.com/user-attachments/files/(?P<id>[0-9]+)/(?P<name>[A-Za-z0-9._-]+)')
LIST_FILE = re.compile(r'^[A-Za-z0-9._-]+\.txt$', re.IGNORECASE)
DATE_IN_NAME = re.compile(r'-(?P<date>20[0-9]{6})\.txt$', re.IGNORECASE)
DISCUSSION_HREF = re.compile(r'^(?:https://github\.com)?/orgs/wolfi-dev/discussions/(?P<number>[0-9]+)/?$')
NOTICE_TITLE = re.compile(r'Package Removal Notice', re.IGNORECASE)
_TITLE = re.compile(r'<title>(?P<title>[^<]*)</title>', re.IGNORECASE)
MAX_SAMPLES = 20


class ListError(ValueError):
    """The list bytes are not UTF-8 text."""


def hyphen_prefixes(stem):
    """Every name an APK file stem can start with: each prefix ending before a hyphen, and the stem."""
    out = {stem[:i] for i, char in enumerate(stem) if char == '-' and i > 0}
    out.add(stem)
    return out


def parse_list(data):
    """Classify every line; return counts, the exact set and the ambiguous names."""
    try:
        text = data.decode('utf-8-sig')
    except UnicodeDecodeError as exc:
        raise ListError(f'lista não é UTF-8: {exc}') from None
    exact, ambiguous, unparsed = set(), {}, []
    counts = {'lines': 0, 'blank': 0, 'exact': 0, 'exact_unique': 0, 'duplicates': 0,
              'without_version': 0, 'unparsed': 0}
    for raw_line in text.splitlines():
        counts['lines'] += 1
        line = raw_line.strip()
        if not line:
            counts['blank'] += 1
            continue
        if EXACT.match(line):
            counts['exact'] += 1
            if line in exact:
                counts['duplicates'] += 1
            exact.add(line)
            continue
        stem = line[:-4] if line.endswith('.apk') else line
        if stem and TOKEN.match(stem):
            counts['without_version'] += 1
            for name in hyphen_prefixes(stem):
                ambiguous.setdefault(name, []).append(line)
            continue
        counts['unparsed'] += 1
        if len(unparsed) < MAX_SAMPLES:
            unparsed.append(line[:200])
    counts['exact_unique'] = len(exact)
    status = 'complete' if counts['unparsed'] == 0 else 'partial'
    return {'status': status, 'counts': counts, 'exact': exact, 'ambiguous': ambiguous,
            'unparsed_samples': unparsed}


def match(name, version, parsed):
    """``('hit'|'inconclusive'|'miss', lines)`` for one locked package against one list."""
    filename = f'{name}-{version}.apk'
    if filename in parsed['exact']:
        return 'hit', [filename]
    if name in parsed['ambiguous']:
        return 'inconclusive', parsed['ambiguous'][name][:MAX_SAMPLES]
    return 'miss', []


def attachments(page):
    """Every ``.txt`` attachment linked from a removal-notice page.

    The file names vary between notices (``wolfi-withdrawn-packages-20261111.txt``,
    ``withdrawn-packages.txt``, ``wolfi-packages-scheduled-for-removal-sept-2025.txt``),
    so the name is not a filter: the content decides, and a text that is not a list
    of APK file names stays partial (inconclusive) in the report.
    """
    found = {}
    for m in ATTACHMENT.finditer(page):
        if not LIST_FILE.match(m.group('name')):
            continue
        dated = DATE_IN_NAME.search(m.group('name'))
        date = dated.group('date') if dated else None
        found[m.group(0)] = {
            'url': m.group(0), 'file_id': m.group('id'), 'filename': m.group('name'),
            'date_in_name': f'{date[:4]}-{date[4:6]}-{date[6:]}' if date else None}
    return sorted(found.values(), key=lambda a: int(a['file_id']))


def page_title(page):
    m = _TITLE.search(page)
    return html.unescape(m.group('title')).strip() if m else None


class _Anchors(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self._open = [], None

    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            self._open = [dict(attrs).get('href') or '', []]

    def handle_data(self, data):
        if self._open is not None:
            self._open[1].append(data)

    def handle_endtag(self, tag):
        if tag == 'a' and self._open is not None:
            self.links.append((self._open[0], ' '.join(''.join(self._open[1]).split())))
            self._open = None


def discussions(page):
    """Discussion numbers and link texts found on a Discussions listing page."""
    parser = _Anchors()
    parser.feed(page)
    titles = {}
    for href, text in parser.links:
        m = DISCUSSION_HREF.match(href.split('#')[0].split('?')[0])
        if m:
            number = int(m.group('number'))
            if len(text) > len(titles.get(number, '')):
                titles[number] = text
    return [{'number': n, 'title': titles[n]} for n in sorted(titles)]


def is_notice(title):
    return bool(title and NOTICE_TITLE.search(title))
