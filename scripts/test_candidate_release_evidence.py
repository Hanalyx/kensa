"""Offline main run, attempt and artifact selection controls."""
from pathlib import Path
import unittest
from unittest import mock

import release_evidence

from release_evidence import POST, SNAPSHOT, REPO, WORKFLOW, select_runs, select_artifact
from candidate_bundle import artifact_name


class ReleaseEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.sha = 'a' * 40
        self.run = dict(event='workflow_dispatch', run_number=2, status='completed', conclusion='success',
                        head_sha=self.sha, head_branch='main', path=WORKFLOW, id=123, run_attempt=2,
                        repository={'full_name': REPO}, head_repository={'full_name': REPO})
        self.jobs = [dict(name=name, run_id=123, head_sha=self.sha, status='completed', conclusion='success')
                     for name in [POST, SNAPSHOT]]
        self.artifact = dict(id=812, name=artifact_name(self.sha, 123, 2), digest='sha256:' + 'c' * 64, expired=False)
        self.runs = [self.run]
        self.artifacts = [self.artifact]
        self.data = {
            self.url('workflow_dispatch'): {'workflow_runs': self.runs},
            self.url('push'): {'workflow_runs': []},
            self.url('schedule'): {'workflow_runs': []},
            'runs/123/attempts/2/jobs?per_page=100': {'jobs': self.jobs},
            f"runs/123/artifacts?name={self.artifact['name']}&per_page=100": {'artifacts': self.artifacts},
        }

    def url(self, event):
        return f'workflows/ci.yml/runs?branch=main&head_sha={self.sha}&event={event}&per_page=100'

    def test_tagged_checkout_version_and_tree_binding(self):
        root = Path(__file__).resolve().parents[1]
        version = (root / 'VERSION').read_text().strip()
        tree = 'b' * 40
        env = {'GITHUB_REF': 'refs/tags/v' + version, 'GITHUB_SHA': self.sha, 'GITHUB_REPOSITORY': REPO}
        with (mock.patch.dict('os.environ', env), mock.patch('pathlib.Path.read_text', return_value=version),
              mock.patch('subprocess.check_output', side_effect=[self.sha, tree] * 3),
              mock.patch('subprocess.run') as download, mock.patch('builtins.print'),
              mock.patch.object(release_evidence, 'api', side_effect=self.data.__getitem__),
              mock.patch.object(release_evidence, 'unpack_verified_zip') as verify):
            for change in ({'GITHUB_SHA': 'c' * 40}, {'GITHUB_REF': 'refs/tags/vother'}):
                with mock.patch.dict('os.environ', change), self.assertRaises(ValueError):
                    release_evidence.main()
            download.assert_not_called()
            release_evidence.main()
            verify.assert_called_once()
            expected = verify.call_args.args[-1]
            self.assertEqual(expected['candidate_sha'], self.sha)
            self.assertEqual(expected['source_tree'], tree)
            self.assertEqual(expected['workflow_ref'], REPO + '/' + WORKFLOW + '@refs/heads/main')
            self.assertEqual(expected['snapshot_version'], version + '-SNAPSHOT-' + self.sha[:7])
            self.assertEqual(expected['artifact_id'], str(self.artifact['id']))

    def test_dispatch_matches_one_attempt(self):
        runs = select_runs(self.sha, self.data.__getitem__)
        self.assertEqual(runs, {POST: self.run, SNAPSHOT: self.run})
        self.assertEqual(select_artifact(runs[SNAPSHOT], self.data.__getitem__), self.artifact)

    def test_push_and_scheduled_snapshot(self):
        self.run['event'] = 'push'
        scheduled = dict(self.run, event='schedule', id=456, run_number=3)
        self.runs.clear()
        self.data[self.url('push')]['workflow_runs'] = [self.run]
        self.data[self.url('schedule')]['workflow_runs'] = [scheduled]
        self.data['runs/456/attempts/2/jobs?per_page=100'] = {'jobs': [dict(self.jobs.pop(), run_id=456)]}
        self.assertEqual(select_runs(self.sha, self.data.__getitem__), {POST: self.run, SNAPSHOT: scheduled})

    def test_full_schedule_page_does_not_hide_push_or_newer_dispatch(self):
        push = dict(self.run, event='push', run_number=1)
        self.runs.clear()
        self.data[self.url('push')]['workflow_runs'] = [push]
        page = [dict(self.run, event='schedule', run_number=n, id=500+n) for n in range(101, 1, -1)]
        self.data[self.url('schedule')] = {'workflow_runs': page, 'total_count': 101}
        self.data['runs/601/attempts/2/jobs?per_page=100'] = {'jobs': [dict(self.jobs[1], run_id=601)]}
        self.assertEqual(select_runs(self.sha, self.data.__getitem__), {POST: push, SNAPSHOT: page[0]})
        self.runs.append(dict(self.run, run_number=102, id=602, status='queued'))
        with self.assertRaisesRegex(ValueError, 'unsuccessful'):
            select_runs(self.sha, self.data.__getitem__)

    def test_wrong_run_or_failed_newer_attempt(self):
        for field, value in [('event', 'pull_request'), ('head_sha', 'b' * 40), ('path', 'other.yml'),
                             ('head_branch', 'candidate'), ('head_repository', {'full_name': 'other/kensa'}),
                             ('conclusion', 'failure'), ('status', 'queued')]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                older = dict(self.run, run_number=1)
                self.runs[:] = [dict(self.run, **{field: value})]
                if field != 'event':
                    self.runs.append(older)
                select_runs(self.sha, self.data.__getitem__)

    def test_failed_or_missing_job(self):
        for job in self.jobs:
            for key, value in [('conclusion', 'failure'), ('conclusion', 'skipped'), ('name', 'other'),
                               ('head_sha', 'b' * 40), ('run_id', 999)]:
                saved = job[key]
                job[key] = value
                with self.subTest(job=job['name'], key=key), self.assertRaises(ValueError):
                    select_runs(self.sha, self.data.__getitem__)
                job[key] = saved

    def test_missing_expired_or_wrong_attempt(self):
        for records in ([], [dict(self.artifact, expired=True)], [dict(self.artifact, digest='')],
                        [dict(self.artifact, name=artifact_name(self.sha, 123, 1))], [self.artifact] * 2):
            self.artifacts[:] = records
            with self.subTest(records=records), self.assertRaises(ValueError):
                select_artifact(self.run, self.data.__getitem__)

    def test_separate_read_only_job_required_before_signing(self):
        text = (Path(__file__).resolve().parents[1] / '.github/workflows/release.yml').read_text()
        gate, release = text.split('  release-evidence:\n', 1)[1].split('\n  release:\n', 1)
        for part in ('contents: read', 'actions: read', 'python3 -B scripts/release_evidence.py'):
            self.assertIn(part, gate)
        for part in (': write', 'secrets.', 'continue-on-error'):
            self.assertNotIn(part, gate)
        self.assertIn('needs: release-evidence', release)

    def test_revalidation_checks_latest_run_attempt_and_artifact(self):
        get = self.data.__getitem__
        stamp = release_evidence.observation(self.sha, select_runs(self.sha, get), self.artifact)
        release_evidence.revalidate(self.sha, stamp, get)
        for change in [dict(id=456, run_number=3), dict(run_attempt=3), dict(conclusion='failure')]:
            run = dict(self.run, **change)
            self.runs[:] = [run]
            rid, attempt = run['id'], run['run_attempt']
            self.data[f'runs/{rid}/attempts/{attempt}/jobs?per_page=100'] = {
                'jobs': [dict(job, run_id=rid) for job in self.jobs]}
            name = artifact_name(self.sha, rid, attempt)
            self.data[f'runs/{rid}/artifacts?name={name}&per_page=100'] = {
                'artifacts': [dict(self.artifact, name=name)]}
            with self.subTest(change=change), self.assertRaises(ValueError):
                release_evidence.revalidate(self.sha, stamp, get)
        self.runs[:] = [self.run]
        self.data[f"runs/123/artifacts?name={self.artifact['name']}&per_page=100"] = {
            'artifacts': [dict(self.artifact, id=813)]}
        with self.assertRaisesRegex(ValueError, 'evidence changed'):
            release_evidence.revalidate(self.sha, stamp, get)

    def test_cutoff_precedes_release(self):
        text = (Path(__file__).resolve().parents[1] / '.github/workflows/release.yml').read_text()
        self.assertIn('steps.verify.outputs.observation', text)
        self.assertIn('needs.release-evidence.outputs.observation', text)
        self.assertLess(text.index('release_evidence.py --revalidate'), text.index('goreleaser release --clean'))
