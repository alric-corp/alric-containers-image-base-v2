"""Criteria 1 and 2: every state of every channel, with the evidence it needs, and without it."""
import unittest

from tools.catalog_support import schema as s
from tools.catalog_support.tests import REFERENCE, arch, channel, ev, load, no_fix, pkg, steps
from tools.catalog_support.validate import validate_document

ARCHES = s.ARCHITECTURES


def sustaining(channel_name, state):
    """Minimal evidence that sustains ``state`` in ``channel_name`` (per architecture for channel 4)."""
    if state == s.NO_EVIDENCE:
        return []
    table = {
        s.UPSTREAM_MAINTAINED: [ev('upstream_policy', 'maintained')],
        s.UPSTREAM_ENDED: [ev('upstream_policy', 'ended')],
        s.CHANNEL_MAINTAINED: [ev('recipe', 'present')],
        s.CHANNEL_WITHDRAWN: [ev('recipe', 'absent', status=404)],
        s.FIX_ANNOUNCED: [pkg('advisory', 'announces')],
        s.FIX_NOT_ANNOUNCED: [pkg('advisory', 'does_not_announce')],
        s.INSTALLABLE: steps('x86_64'),
        s.NOT_INSTALLABLE: [pkg('download', 'not_found', status=404)],
    }
    if state == s.INCONCLUSIVE:
        kind = {s.UPSTREAM_SUPPORT: 'upstream_policy', s.PUBLIC_CHANNEL: 'recipe'}.get(channel_name)
        if kind:
            return [ev(kind, None, status=None, failure='timeout')]
        if channel_name == s.FIX_AVAILABLE:
            return [pkg('advisory', None, status=None, failure='timeout')]
        return [pkg('download', None, status=None, failure='timeout')]
    return table[state]


def document_with(channel_name, state, evidence):
    document = load()
    if channel_name == s.FIX_INSTALLABLE:
        installable = channel(document, s.FIX_INSTALLABLE)
        installable['state'] = state
        for name in ARCHES:
            arch(document, name).update(state=state, evidence=[dict(e, source=e['source'].replace('x86_64', name))
                                                               for e in evidence])
        return document
    if channel_name == s.FIX_AVAILABLE and state != s.FIX_ANNOUNCED:
        no_fix(document)
    target = channel(document, channel_name)
    target['state'] = state
    target['evidence'] = evidence
    if channel_name == s.UPSTREAM_SUPPORT:
        target['declared_end'] = None
    return document


class EveryStateTest(unittest.TestCase):
    def test_every_state_is_valid_with_its_evidence(self):
        for channel_name in s.CHANNELS:
            for state in s.STATES[channel_name]:
                with self.subTest(channel=channel_name, state=state):
                    result = validate_document(document_with(channel_name, state, sustaining(channel_name, state)),
                                               REFERENCE)
                    self.assertEqual(result.problems, ())
                    self.assertEqual(result.units[0]['states'][channel_name], state)

    def test_every_state_but_absence_is_refused_without_evidence(self):
        for channel_name in s.CHANNELS:
            for state in s.STATES[channel_name]:
                if state == s.NO_EVIDENCE:
                    continue
                with self.subTest(channel=channel_name, state=state):
                    result = validate_document(document_with(channel_name, state, []), REFERENCE)
                    self.assertTrue(result.problems)
                    self.assertTrue(any('sem evidência' in p.message and p.path.endswith('.state')
                                        for p in result.problems), result.problems)

    def test_absence_with_conclusive_evidence_is_refused(self):
        for channel_name in s.CHANNELS:
            positive, _ = s.CONCLUSIVE[channel_name]
            with self.subTest(channel=channel_name):
                result = validate_document(document_with(channel_name, s.NO_EVIDENCE,
                                                         sustaining(channel_name, positive)), REFERENCE)
                self.assertTrue(any(f'a evidência sustenta {positive}' in p.message for p in result.problems),
                                result.problems)

    def test_every_channel_has_two_conclusive_states_and_the_two_common_ones(self):
        for channel_name in s.CHANNELS:
            self.assertEqual(len(s.STATES[channel_name]), 4)
            self.assertEqual(s.STATES[channel_name][2:], (s.INCONCLUSIVE, s.NO_EVIDENCE))
        self.assertEqual(len(set(s.CONCLUSIVE_STATES)), 8)

    def test_the_example_record_and_the_full_fixture_are_valid(self):
        for name, units in (('minimo.json', 1), ('valido.json', 3)):
            with self.subTest(fixture=name):
                result = validate_document(load(name), REFERENCE)
                self.assertEqual(result.problems, ())
                self.assertEqual(len(result.units), units)

    def test_full_fixture_derives_the_expected_states(self):
        result = validate_document(load('valido.json'), REFERENCE)
        states = {u['unit']: u['states'] for u in result.units}
        self.assertEqual(states['unidade-a'], {
            s.UPSTREAM_SUPPORT: s.UPSTREAM_MAINTAINED, s.PUBLIC_CHANNEL: s.CHANNEL_MAINTAINED,
            s.FIX_AVAILABLE: s.FIX_ANNOUNCED, s.FIX_INSTALLABLE: s.INSTALLABLE})
        self.assertEqual(states['unidade-b'], {
            s.UPSTREAM_SUPPORT: s.UPSTREAM_MAINTAINED, s.PUBLIC_CHANNEL: s.CHANNEL_WITHDRAWN,
            s.FIX_AVAILABLE: s.FIX_ANNOUNCED, s.FIX_INSTALLABLE: s.NOT_INSTALLABLE})
        self.assertEqual(states['unidade-c'], {
            s.UPSTREAM_SUPPORT: s.UPSTREAM_ENDED, s.PUBLIC_CHANNEL: s.INCONCLUSIVE,
            s.FIX_AVAILABLE: s.NO_EVIDENCE, s.FIX_INSTALLABLE: s.NO_EVIDENCE})
        reasons = sorted({item['reason'] for u in result.units for item in u['not_counted']})
        self.assertEqual(reasons, ['repositório não autorizado', 'tipo complementar: não decide o canal',
                                   'versão diferente da versão-alvo'])


if __name__ == '__main__':
    unittest.main()
