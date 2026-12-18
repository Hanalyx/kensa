#!/usr/bin/env python3
"""Fail CI on Specter findings that Specter's own exit code lets through.

concrete:    read `specter check --concrete --json`. Every Tier 1 criterion
             that states neither inputs nor expected_output must be listed in
             the baseline. The baseline may only shrink: an entry that is no
             longer vague must be removed, and with --previous-ref no entry
             may appear that the baseline at that Git revision lacked.

constraints: read `specter coverage --constraints --json`. A constraint that
             declares evidence_required must have no missing evidence.
             Specter reports the gap but still exits 0.

Both read JSON and fail closed on any shape they do not recognize.
Exit 0 passes, 1 is a gate failure, 2 is unreadable input.
"""
import argparse
import json
import re
import subprocess
import sys

VAGUE = re.compile(r'^Criterion (AC-\d+) in "([^"]+)" carries neither inputs nor expected_output')
ENTRY = re.compile(r'^[a-z0-9][a-z0-9-]*:AC-\d+$')
POLICIES = {'required', 'waived', 'undeclared'}


class InputError(Exception):
    pass


def load_json(path):
    try:
        with open(path, encoding='utf-8') as stream:
            data = json.load(stream)
    except (OSError, ValueError) as err:
        raise InputError(f'{path}: {err}') from err
    if not isinstance(data, dict):
        raise InputError(f'{path}: top level is not an object')
    return data


def vague_tier1(report):
    """Return the spec:AC entries Specter reports as vague at error severity."""
    diagnostics = report.get('diagnostics')
    summary = report.get('summary')
    if not isinstance(diagnostics, list) or not isinstance(summary, dict):
        raise InputError('concrete report lacks diagnostics or summary')
    found = set()
    errors = 0
    for item in diagnostics:
        if not isinstance(item, dict):
            raise InputError(f'diagnostic is not an object: {item!r}')
        if item.get('severity') != 'error':
            continue
        errors += 1
        match = VAGUE.match(str(item.get('message', '')))
        if item.get('kind') != 'vague_criterion' or not match or match.group(2) != item.get('spec_id'):
            raise InputError(f'unrecognized error diagnostic: {item!r}')
        found.add(f'{match.group(2)}:{match.group(1)}')
    if errors != summary.get('errors') or errors != len(found):
        raise InputError(f'{errors} error diagnostics, {len(found)} distinct, '
                         f'summary says {summary.get("errors")!r}')
    return found


def read_baseline(text, name):
    entries = [line.strip() for line in text.splitlines()]
    entries = [line for line in entries if line and not line.startswith('#')]
    bad = [line for line in entries if not ENTRY.match(line)]
    if bad:
        raise InputError(f'{name}: malformed entries: {bad[:5]}')
    if entries != sorted(set(entries)):
        raise InputError(f'{name}: entries must be sorted and unique')
    return set(entries)


def git(*args):
    done = subprocess.run(['git', *args], capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise InputError(f'git {" ".join(args)} failed: {done.stderr.strip()}')
    return done.stdout


def baseline_at(ref, path):
    """Return the baseline text at a Git revision, or None if it has no such file.

    Only a revision that resolves and lacks the file returns None. Any other
    Git failure raises, so an unreadable revision never skips the comparison.
    """
    commit = git('rev-parse', '--verify', '--end-of-options', f'{ref}^{{commit}}').strip()
    if not git('ls-tree', '--name-only', '--end-of-options', commit, '--', path).strip():
        return None
    return git('show', f'{commit}:{path}')


def check_concrete(report, baseline, previous=None):
    current = vague_tier1(report)
    problems = [f'new vague Tier 1 criterion {e}: add inputs and expected_output'
                for e in sorted(current - baseline)]
    problems += [f'{e} is no longer vague: remove it from the baseline'
                 for e in sorted(baseline - current)]
    if previous is not None:
        problems += [f'{e} was added to the baseline: the baseline may only shrink'
                     for e in sorted(baseline - previous)]
    return problems


def check_constraints(report):
    rows = report.get('constraints')
    if not isinstance(rows, list):
        raise InputError('coverage report lacks a constraints array')
    if report.get('stop_reason') is not None:
        raise InputError(f'coverage stopped: {report["stop_reason"]!r}')
    problems = []
    for row in rows:
        if not isinstance(row, dict) or row.get('policy') not in POLICIES:
            raise InputError(f'unrecognized constraint row: {row!r}')
        missing = row.get('missing')
        if not isinstance(missing, list):
            raise InputError(f'constraint row lacks a missing array: {row!r}')
        if row['policy'] == 'required' and missing:
            gaps = ', '.join(f'{m.get("kind")} for {m.get("ac_id")}' for m in missing)
            problems.append(f'{row.get("spec_id")}:{row.get("constraint_id")} requires evidence '
                            f'but is missing {gaps}')
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='gate', required=True)
    concrete = sub.add_parser('concrete')
    concrete.add_argument('report')
    concrete.add_argument('--baseline', required=True)
    concrete.add_argument('--previous-ref', help='Git revision whose baseline this one may not exceed')
    constraints = sub.add_parser('constraints')
    constraints.add_argument('report')
    args = parser.parse_args(argv)
    try:
        report = load_json(args.report)
        if args.gate == 'concrete':
            with open(args.baseline, encoding='utf-8') as stream:
                baseline = read_baseline(stream.read(), args.baseline)
            previous = None
            if args.previous_ref:
                text = baseline_at(args.previous_ref, args.baseline)
                if text is None:
                    # Only the change that introduces the baseline lacks one
                    # at its comparison revision.
                    print(f'::notice::{args.previous_ref} has no {args.baseline}; '
                          'skipping the shrink-only comparison')
                else:
                    previous = read_baseline(text, f'{args.previous_ref}:{args.baseline}')
            problems = check_concrete(report, baseline, previous)
        else:
            problems = check_constraints(report)
    except (InputError, OSError) as err:
        print(f'error: {err}', file=sys.stderr)
        return 2
    for problem in problems:
        print(f'::error::{problem}')
    if not problems:
        print(f'specter {args.gate} gate: pass')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
