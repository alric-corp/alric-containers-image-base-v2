"""Integrity of the transplant table of ``pipeline/PROCEDENCIA.md`` (#37), checked offline against the V2 tree only.

Each row of the table says where an input came from in the V1 (path, Git blob OID, SHA-256) and what it is now in the
V2 (current SHA-256, situation). An ``idêntico`` row must still match the origin byte for byte: the current file hashes
to the SHA-256 of the table, equals the origin SHA-256 and has the Git blob OID of the origin. An ``alterado`` row must
say so, cite the V2 commit that changed it, and carry the current hash of the file, which differs from the origin. So a
silent edit of a transplanted file, an edited table or a dropped declaration of change all fail here. The V1 clone is
never read: the origin hashes live in the table.
"""
import hashlib
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / 'pipeline' / 'PROCEDENCIA.md'
H = r'[0-9a-f]{64}'
ROW = re.compile(
    rf'^\| `([^`]+)` \| `([^`]+)` \| `([0-9a-f]{{40}})` \| `({H})` \| `({H})` \| (.+?) \|$')
ALTERED = re.compile(r'^\*\*alterado\*\* depois do transplante, no commit `[0-9a-f]{40}`$')
EXPECTED_ALTERED = {
    'frameworks/dotnet10.yaml', 'frameworks/dotnet10-dev.yaml',
    'frameworks/nodejs22.yaml', 'frameworks/nodejs22-dev.yaml',
}


def blob_oid(data):
    return hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest()


def rows(text=None):
    text = DOC.read_text(encoding='utf-8') if text is None else text
    section = text.split('## Insumos transplantados', 1)[1].split('Observações:', 1)[0]
    return [m.groups() for m in map(ROW.match, section.splitlines()) if m]


def failures(text=None, read=None):
    """Messages of every violated rule; empty when the table and the tree agree."""
    read = read or (lambda dst: (ROOT / 'pipeline' / dst).read_bytes())
    found = []
    table = rows(text)
    if len(table) != 25:
        found.append(f'expected 25 rows, found {len(table)}')
    declared = set()
    for dst, src, oid, origin, current, situation in table:
        data = read(dst)
        actual = hashlib.sha256(data).hexdigest()
        if actual != current:
            found.append(f'{dst}: current sha256 {actual} differs from the table {current}')
        if situation == 'idêntico':
            if current != origin:
                found.append(f'{dst}: marked idêntico but the table hashes differ')
            if blob_oid(data) != oid:
                found.append(f'{dst}: marked idêntico but the blob OID differs from the origin')
        elif ALTERED.match(situation):
            declared.add(dst)
            if current == origin:
                found.append(f'{dst}: marked alterado but the hash equals the origin')
        else:
            found.append(f'{dst}: unknown situation {situation!r}')
    if declared != EXPECTED_ALTERED:
        found.append(f'declared changes {sorted(declared)} differ from {sorted(EXPECTED_ALTERED)}')
    return found


class ProcedenciaIntegridadeTest(unittest.TestCase):
    def test_table_agrees_with_tree(self):
        self.assertEqual(failures(), [])

    def test_identical_rows_keep_origin_hashes(self):
        identical = [r for r in rows() if r[5] == 'idêntico']
        self.assertEqual(len(identical), 21)
        for dst, _src, oid, origin, current, _s in identical:
            self.assertEqual(hashlib.sha256((ROOT / 'pipeline' / dst).read_bytes()).hexdigest(), origin, dst)
            self.assertEqual(current, origin, dst)

    def test_altered_rows_are_declared_with_commit(self):
        altered = {r[0] for r in rows() if ALTERED.match(r[5])}
        self.assertEqual(altered, EXPECTED_ALTERED)

    def test_mutant_flipped_byte_in_identical_file(self):
        def read(dst):
            data = (ROOT / 'pipeline' / dst).read_bytes()
            return bytes([data[0] ^ 1]) + data[1:] if dst == 'frameworks/go1-26.yaml' else data
        self.assertTrue(failures(read=read))

    def test_mutant_edited_table_hash_is_caught(self):
        text = DOC.read_text(encoding='utf-8')
        first = rows(text)[0][4]
        self.assertTrue(failures(text.replace(first, '0' * 64, 1)))

    def test_mutant_dropped_declaration_is_caught(self):
        text = DOC.read_text(encoding='utf-8')
        self.assertTrue(failures(text.replace('**alterado** depois do transplante', 'idêntico (sem aviso)', 1)))
        self.assertTrue(failures(text.replace('| **alterado** depois do transplante, no commit', '| idêntico, no commit', 1)))


if __name__ == '__main__':
    unittest.main()
