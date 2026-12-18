"""Detect loss of the single-build snapshot, retention and security boundaries."""
from pathlib import Path
import re
import unittest

from candidate_bundle import SNAPSHOT_SHA_LENGTH, snapshot_version

ROOT = Path(__file__).resolve().parent.parent


class CandidateWorkflowTests(unittest.TestCase):
    def test_existing_snapshot_is_the_single_candidate_build_and_verification(self):
        text = (ROOT / '.github/workflows/ci.yml').read_text()
        job = text.split('  release-snapshot:\n', 1)[1].split('  vulnerability-scan:\n', 1)[0]
        self.assertIn("github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'", job)
        self.assertEqual(len(re.findall(r'^        run: .*goreleaser release ', job, re.M)), 1)
        self.assertIn('--snapshot --clean --skip=publish,sign', job)
        self.assertIn('scripts/verify_candidate_artifacts.py', job)
        self.assertIn('scripts/prepare_candidate_inputs.py', job)
        self.assertNotIn('continue-on-error', job)
        self.assertNotIn('secrets.', job)
        self.assertNotIn('release.yml', '\n'.join(line for line in job.split('    steps:', 1)[1].splitlines() if not line.lstrip().startswith('#')))

    def test_retention_cannot_succeed_without_uploaded_evidence(self):
        text = (ROOT / '.github/workflows/ci.yml').read_text()
        job = text.split('  release-snapshot:\n', 1)[1].split('  vulnerability-scan:\n', 1)[0]
        self.assertIn('actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2', job)
        for required in ('retention-days: 90', 'if-no-files-found: error', 'overwrite: false',
                         'include-hidden-files: false', 'candidate-upload.outputs.artifact-id',
                         'candidate-upload.outputs.artifact-digest', 'candidate-upload.outputs.artifact-url'):
            self.assertIn(required, job)
        self.assertLess(job.index('scripts/verify_candidate_artifacts.py'), job.index('actions/upload-artifact@'))
        self.assertIn('Vulnerability Scan (govulncheck)', text)
        self.assertIn('contents: read', text)


    def test_goreleaser_snapshot_name_matches_the_scripts_suffix_rule(self):
        # The scripts rebuild the snapshot version to find the dist files, so
        # the goreleaser template and SNAPSHOT_SHA_LENGTH must name the same
        # prefix. ShortCommit is git's automatic abbreviation, whose length
        # grows with the repository, so no fixed rule can match it.
        text = (ROOT / '.goreleaser.yaml').read_text()
        code = [line for line in text.splitlines() if not line.lstrip().startswith('#')]
        self.assertFalse([line for line in code if 'ShortCommit' in line])
        block = re.search(r'^snapshot:\n((?:  .*\n|\n)*)', text, re.M).group(1)
        templates = re.findall(r'^  version_template: "(.*)"$', block, re.M)
        self.assertEqual(templates, ['{{ .Version }}-SNAPSHOT-{{ slice .FullCommit 0 %d }}' % SNAPSHOT_SHA_LENGTH])
        sha = '4274be88' + '0' * 32  # the failing commit's 8-character abbreviation
        rendered = templates[0].replace('{{ .Version }}', '0.14.0').replace(
            '{{ slice .FullCommit 0 %d }}' % SNAPSHOT_SHA_LENGTH, sha[:SNAPSHOT_SHA_LENGTH])
        self.assertEqual(rendered, snapshot_version('0.14.0', sha))
        self.assertEqual(rendered, '0.14.0-SNAPSHOT-4274be8')


if __name__ == '__main__':unittest.main()
