"""policies/ holds the policy files of the CL-08 and nothing else (#234 corrective; reported on #124).

promote-dev.yml takes the SHA-256 of every file below policies/ and requires the report's
provenance.policies to be exactly that list; inspect-dev.yml runs the same checker. The CLI lists only
POLICY_FILES. One more file in the folder therefore stops every real promotion and inspection at
GO/NO_GO 1, before anything is written, and no offline test saw it: #246 put the identity matrix there
and CI stayed green. This is that missing check.

What this does not prove: the content of a policy (the codec and test_dev_promotion_policy do), or that
a hosted run passes its provenance check.
"""
import hashlib
from pathlib import Path
import shutil
import tempfile
import unittest

from distroless_factory.adapters.file_policies import POLICY_FILES, FilePolicies
from distroless_factory.drivers.policy_files import PolicyDirectory

CHECKOUT = Path(__file__).resolve().parents[2]
POLICIES = CHECKOUT / 'policies'
PROMOTE = CHECKOUT / '.github' / 'workflows' / 'promote-dev.yml'


def whole_folder(root):
    """What the promotion check computes: every file below root, by path relative to it."""
    return {path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(root.rglob('*')) if path.is_file()}


def listed_by_the_cli(root):
    """What the CLI puts in provenance.policies: the policy files it read, and only those."""
    return dict(FilePolicies(PolicyDirectory(root)).provenance)


class PoliciesDirectoryTests(unittest.TestCase):
    def test_the_folder_holds_exactly_the_policy_files(self):
        found = sorted(path.relative_to(POLICIES).as_posix() for path in POLICIES.rglob('*') if not path.is_dir())
        self.assertEqual(found, sorted(POLICY_FILES))

    def test_nothing_in_the_folder_is_a_symbolic_link(self):
        self.assertEqual([path.as_posix() for path in POLICIES.rglob('*') if path.is_symlink()], [])

    def test_the_cli_and_the_promotion_check_see_the_same_files(self):
        self.assertEqual(listed_by_the_cli(POLICIES), whole_folder(POLICIES))

    def test_one_more_file_is_what_makes_the_two_lists_differ(self):
        # The defect, reproduced: the CLI still lists four files, the promotion check counts five.
        with tempfile.TemporaryDirectory() as scratch:
            copy = Path(scratch) / 'policies'
            shutil.copytree(POLICIES, copy)
            self.assertEqual(listed_by_the_cli(copy), whole_folder(copy))
            extra = copy / 'identity' / 'matriz-identidades-autonomia.json'
            extra.parent.mkdir()
            extra.write_bytes(b'{}\n')
            self.assertEqual(listed_by_the_cli(copy), listed_by_the_cli(POLICIES))
            self.assertEqual(sorted(set(whole_folder(copy)) - set(listed_by_the_cli(copy))),
                             ['identity/matriz-identidades-autonomia.json'])

    def test_the_promotion_check_still_compares_the_whole_folder(self):
        # If the workflow stops digesting every file below the folder, this test no longer describes it.
        text = PROMOTE.read_text(encoding='utf-8')
        self.assertIn("for path in sorted(root.rglob('*')):", text)
        self.assertIn("need(provenance.get('policies') == [{'path': path, 'sha256': digest} "
                      "for path, digest in sorted(policies.items())],", text)


if __name__ == '__main__':
    unittest.main()
