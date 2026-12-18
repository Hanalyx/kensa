"""Tests for scripts/specter_gates.py, the concrete and constraint evidence gates."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import specter_gates as gates

FIXTURE = Path(__file__).resolve().parent / 'testdata/fixtures/specter-gates'
MESSAGE = 'Criterion {} in "{}" carries neither inputs nor expected_output, so nothing states what it asserts'


def vague(spec, ac, severity='error'):
    return {'kind': 'vague_criterion', 'severity': severity,
            'message': MESSAGE.format(ac, spec), 'spec_id': spec}


def concrete_report(*diagnostics):
    errors = sum(d['severity'] == 'error' for d in diagnostics)
    return {'diagnostics': list(diagnostics), 'summary': {'errors': errors}}


def row(policy, *missing):
    return {'spec_id': 's', 'constraint_id': 'C-01', 'policy': policy,
            'missing': [{'kind': 'run_result', 'ac_id': ac} for ac in missing]}


class ConcreteGateTests(unittest.TestCase):
    report = concrete_report(vague('a', 'AC-01'), vague('b', 'AC-02'), vague('c', 'AC-03', 'warning'))

    def test_baseline_matching_report_passes(self):
        self.assertEqual(gates.check_concrete(self.report, {'a:AC-01', 'b:AC-02'}), [])

    def test_lower_tier_warnings_are_not_gated(self):
        self.assertEqual(gates.vague_tier1(self.report), {'a:AC-01', 'b:AC-02'})

    def test_new_vague_criterion_fails(self):
        problems = gates.check_concrete(self.report, {'a:AC-01'})
        self.assertEqual(len(problems), 1)
        self.assertIn('new vague Tier 1 criterion b:AC-02', problems[0])

    def test_entry_no_longer_vague_must_be_removed(self):
        problems = gates.check_concrete(self.report, {'a:AC-01', 'b:AC-02', 'z:AC-09'})
        self.assertEqual(problems, ['z:AC-09 is no longer vague: remove it from the baseline'])

    def test_baseline_may_not_grow_against_previous(self):
        problems = gates.check_concrete(self.report, {'a:AC-01', 'b:AC-02'}, previous={'a:AC-01'})
        self.assertEqual(problems, ['b:AC-02 was added to the baseline: the baseline may only shrink'])

    def test_unrecognized_error_diagnostic_fails_closed(self):
        for item in ({'kind': 'orphan_constraint', 'severity': 'error', 'message': 'x', 'spec_id': 'a'},
                     dict(vague('a', 'AC-01'), spec_id='other'),
                     dict(vague('a', 'AC-01'), message='Criterion AC-01 reworded')):
            with self.subTest(item=item), self.assertRaises(gates.InputError):
                gates.vague_tier1(concrete_report(item))

    def test_summary_must_agree_with_diagnostics(self):
        report = concrete_report(vague('a', 'AC-01'))
        report['summary']['errors'] = 2
        with self.assertRaises(gates.InputError):
            gates.vague_tier1(report)
        with self.assertRaises(gates.InputError):
            gates.vague_tier1({'diagnostics': []})

    def test_baseline_format(self):
        self.assertEqual(gates.read_baseline('# note\n\na:AC-01\nb:AC-02\n', 'b'), {'a:AC-01', 'b:AC-02'})
        for text in ('b:AC-02\na:AC-01\n', 'a:AC-01\na:AC-01\n', 'a AC-01\n', 'A:AC-01\n'):
            with self.subTest(text=text), self.assertRaises(gates.InputError):
                gates.read_baseline(text, 'b')


class ConstraintGateTests(unittest.TestCase):
    def test_required_with_missing_evidence_fails(self):
        problems = gates.check_constraints({'constraints': [row('required', 'AC-02')], 'stop_reason': None})
        self.assertEqual(problems, ['s:C-01 requires evidence but is missing run_result for AC-02'])

    def test_complete_waived_and_undeclared_pass(self):
        report = {'constraints': [row('required'), row('waived', 'AC-01'), row('undeclared', 'AC-01')]}
        self.assertEqual(gates.check_constraints(report), [])

    def test_unrecognized_shape_fails_closed(self):
        for report in ({}, {'constraints': [row('mandatory')]}, {'constraints': [{'policy': 'required'}]},
                       {'constraints': [], 'stop_reason': {'kind': 'unmet_precondition'}}):
            with self.subTest(report=report), self.assertRaises(gates.InputError):
                gates.check_constraints(report)


SCRIPT = Path(__file__).resolve().parent / 'specter-concrete-ratchet.sh'
BASELINE = 'specs/concrete-baseline.txt'


def sh(cwd, *args):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, check=True).stdout.strip()


class RatchetRevisionTests(unittest.TestCase):
    """Run specter-concrete-ratchet.sh in a shallow clone of a local origin."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.origin = self.root / 'origin'
        self.origin.mkdir()
        sh(self.origin, 'git', 'init', '-q', '-b', 'main')
        sh(self.origin, 'git', 'config', 'user.email', 'test@example.invalid')
        sh(self.origin, 'git', 'config', 'user.name', 'test')
        (self.root / 'report.json').write_text(json.dumps(concrete_report(vague('a', 'AC-01'), vague('b', 'AC-02'))))

    def commit(self, baseline):
        if baseline is None:
            (self.origin / 'README').write_text('no baseline\n')
        else:
            (self.origin / 'specs').mkdir(exist_ok=True)
            (self.origin / BASELINE).write_text(''.join(f'{e}\n' for e in baseline))
        sh(self.origin, 'git', 'add', '-A')
        sh(self.origin, 'git', 'commit', '-q', '-m', 'x')
        return sh(self.origin, 'git', 'rev-parse', 'HEAD')

    def run_ratchet(self, event, before='', ref='main'):
        clone = self.root / f'clone-{event}-{len(list(self.root.iterdir()))}'
        sh(self.root, 'git', 'clone', '-q', '--depth=1', '--branch', ref, f'file://{self.origin}', str(clone))
        env = dict(os.environ, GITHUB_EVENT_NAME=event, BEFORE=before)
        return subprocess.run([str(SCRIPT), str(self.root / 'report.json')], cwd=clone, env=env,
                              capture_output=True, text=True, check=False)

    def test_push_compares_with_before(self):
        before = self.commit(['a:AC-01'])
        self.commit(['a:AC-01', 'b:AC-02'])
        done = self.run_ratchet('push', before)
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn('b:AC-02 was added to the baseline', done.stdout)

    def test_push_without_before_compares_with_parent(self):
        for before in ('', '0' * 40):
            with self.subTest(before=before):
                self.commit(['a:AC-01'])
                self.commit(['a:AC-01', 'b:AC-02'])
                done = self.run_ratchet('push', before)
                self.assertEqual(done.returncode, 1, done.stderr)
                self.assertIn('b:AC-02 was added to the baseline', done.stdout)

    def test_shrinking_push_passes(self):
        before = self.commit(['a:AC-01', 'b:AC-02', 'c:AC-03'])
        self.commit(['a:AC-01', 'b:AC-02'])
        done = self.run_ratchet('push', before)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_pull_request_compares_with_main(self):
        self.commit(['a:AC-01'])
        sh(self.origin, 'git', 'checkout', '-q', '-b', 'topic')
        self.commit(['a:AC-01', 'b:AC-02'])
        done = self.run_ratchet('pull_request', ref='topic')
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn('b:AC-02 was added to the baseline', done.stdout)

    def test_only_an_absent_file_skips_the_comparison(self):
        before = self.commit(None)
        self.commit(['a:AC-01', 'b:AC-02'])
        done = self.run_ratchet('push', before)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn('skipping the shrink-only comparison', done.stdout)

    def test_unreadable_revision_fails_closed(self):
        self.commit(['a:AC-01', 'b:AC-02'])
        done = self.run_ratchet('push', 'f' * 40)
        self.assertNotEqual(done.returncode, 0)
        self.assertNotIn('skipping', done.stdout)
        done = self.run_ratchet('push', 'not-a-commit')
        self.assertEqual(done.returncode, 2)

    def test_lookup_errors_raise(self):
        self.commit(['a:AC-01'])
        cwd = os.getcwd()
        os.chdir(self.origin)
        self.addCleanup(os.chdir, cwd)
        self.assertEqual(gates.baseline_at('HEAD', BASELINE), 'a:AC-01\n')
        self.assertIsNone(gates.baseline_at('HEAD', 'specs/absent.txt'))
        for ref in ('f' * 40, 'no-such-ref', '--output=x'):
            with self.subTest(ref=ref), self.assertRaises(gates.InputError):
                gates.baseline_at(ref, BASELINE)


class LiveSpecterTests(unittest.TestCase):
    """Run the installed Specter on the fixture workspace.

    Skips when specter is absent, unless SPECTER_GATES_LIVE=1, which CI sets
    so that a missing binary fails instead of skipping.
    """

    def setUp(self):
        self.specter = shutil.which('specter')
        if not self.specter:
            if os.environ.get('SPECTER_GATES_LIVE') == '1':
                self.fail('SPECTER_GATES_LIVE=1 but specter is not on PATH')
            self.skipTest('specter is not on PATH')
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name) / 'ws'
        shutil.copytree(FIXTURE, self.work)

    def run_specter(self, *args, ok=(0,)):
        done = subprocess.run([self.specter, *args], cwd=self.work, capture_output=True, text=True, check=False)
        self.assertIn(done.returncode, ok, done.stderr)
        return done.stdout

    def run_gate(self, *args):
        return gates.main(list(args))

    def test_concrete_gate_on_real_output(self):
        (self.work / 'out.json').write_text(self.run_specter('check', '--concrete', '--json', ok=(1,)))
        (self.work / 'empty.txt').write_text('')
        (self.work / 'base.txt').write_text('gates-fixture:AC-03\n')
        report = str(self.work / 'out.json')
        self.assertEqual(self.run_gate('concrete', report, '--baseline', str(self.work / 'empty.txt')), 1)
        self.assertEqual(self.run_gate('concrete', report, '--baseline', str(self.work / 'base.txt')), 0)

    def test_constraint_gate_on_real_output(self):
        self.run_specter('ingest', '--go-test', 'run-events.json')
        # Specter itself exits 0 while a required constraint lacks evidence.
        out = self.run_specter('coverage', '--constraints', '--strictness', 'annotation', '--json')
        (self.work / 'out.json').write_text(out)
        report = gates.load_json(self.work / 'out.json')
        self.assertEqual(gates.check_constraints(report),
                         ['gates-fixture:C-02 requires evidence but is missing run_result for AC-02'])
        self.assertEqual(self.run_gate('constraints', str(self.work / 'out.json')), 1)


if __name__ == '__main__':
    unittest.main()
