"""Verify main CI and retained snapshot for the exact release commit, without executing payloads."""
import hashlib
import json
import sys
import os
from pathlib import Path
import subprocess
import tempfile

from candidate_bundle import artifact_name, binding_for, require, snapshot_version, unpack_verified_zip

REPO = 'Hanalyx/kensa'
WORKFLOW = '.github/workflows/ci.yml'
POST = 'Post-merge verification'
SNAPSHOT = 'Release snapshot (no publish, no sign)'


def api(path):
    return json.loads(subprocess.check_output(['gh', 'api', f'repos/{REPO}/actions/{path}']))


def select_runs(sha, get):
    # A busy schedule can fill an entire page and hide the latest push.
    # Fetch each event independently and compare run numbers across events.
    runs = []
    for event in ('push', 'schedule', 'workflow_dispatch'):
        path = f'workflows/ci.yml/runs?branch=main&head_sha={sha}&event={event}&per_page=100'
        page = get(path)['workflow_runs']
        require(all(run['event'] == event for run in page), 'unexpected event in workflow response')
        runs.extend(page)
    selected = {}
    for job, events in ((POST, ('push', 'workflow_dispatch')), (SNAPSHOT, ('schedule', 'workflow_dispatch'))):
        eligible = [r for r in runs if r['event'] in events]
        require(eligible, f'missing {job} run for {sha}')
        # Never fall back to an older green run after a failed or pending replacement.
        run = max(eligible, key=lambda r: r['run_number'])
        require(run['path'] == WORKFLOW and run['head_branch'] == 'main' and run['head_sha'] == sha
                and run['repository']['full_name'] == run['head_repository']['full_name'] == REPO,
                'unexpected workflow, source or revision')
        require(run['status'] == 'completed' and run['conclusion'] == 'success', f'unsuccessful {job} run')
        rid, attempt = run['id'], run['run_attempt']
        artifact_name(sha, rid, attempt)
        jobs = get(f'runs/{rid}/attempts/{attempt}/jobs?per_page=100')['jobs']
        matches = [j for j in jobs if j['name'] == job]
        require(len(matches) == 1 and matches[0]['run_id'] == rid and matches[0]['head_sha'] == sha
                and matches[0]['status'] == 'completed' and matches[0]['conclusion'] == 'success',
                f'missing or unsuccessful job: {job}')
        selected[job] = run
    return selected


def select_artifact(run, get):
    name = artifact_name(run['head_sha'], run['id'], run['run_attempt'])
    artifacts = get(f"runs/{run['id']}/artifacts?name={name}&per_page=100")['artifacts']
    matches = [a for a in artifacts if a['name'] == name]
    require(len(matches) == 1 and matches[0]['expired'] is False, 'missing, duplicate or expired snapshot')
    artifact = matches[0]
    require(type(artifact['id']) is int and artifact['id'] > 0 and artifact['digest'], 'missing artifact identity')
    return artifact


def observation(sha, runs, artifact):
    # Bound to the verified payload and both successful CI attempts.
    identity = [sha, runs[POST]['id'], runs[POST]['run_attempt'],
                runs[SNAPSHOT]['id'], runs[SNAPSHOT]['run_attempt'],
                artifact['id'], artifact['digest']]
    return hashlib.sha256(json.dumps(identity).encode()).hexdigest()


def revalidate(sha, previous, get):
    runs = select_runs(sha, get)
    artifact = select_artifact(runs[SNAPSHOT], get)
    require(observation(sha, runs, artifact) == previous,
            'release evidence changed since verification')


def main(recheck=False):
    sha = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    tree = subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], text=True).strip()
    require(os.environ['GITHUB_REPOSITORY'] == REPO and os.environ['GITHUB_SHA'] == sha, 'wrong checkout')
    version = Path('VERSION').read_text().strip()
    require(os.environ['GITHUB_REF'] == 'refs/tags/v' + version, 'tag differs from VERSION')
    if recheck:
        revalidate(sha, os.environ['VERIFIED_OBSERVATION'], api)
        return
    runs = select_runs(sha, api)
    run = runs[SNAPSHOT]
    artifact = select_artifact(run, api)
    expected = binding_for(sha, tree, REPO, run['id'], run['run_attempt'],
                           f'{REPO}/{WORKFLOW}@refs/heads/main', snapshot_version(version, sha))
    expected['artifact_id'] = str(artifact['id'])
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / 'snapshot.zip'
        with archive.open('xb') as output:
            subprocess.run(['gh', 'api', f"repos/{REPO}/actions/artifacts/{artifact['id']}/zip"],
                           stdout=output, check=True)
        unpack_verified_zip(archive, artifact, run, Path(tmp) / 'snapshot', expected)
    stamp = observation(sha, runs, artifact)
    if 'GITHUB_OUTPUT' in os.environ:
        with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
            print('observation=' + stamp, file=output)
    print(json.dumps(dict(expected, digest=artifact['digest'], post_merge_run=runs[POST]['id'],
                          post_merge_attempt=runs[POST]['run_attempt'])))


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--revalidate']), 'unexpected release argument')
    main(sys.argv[1:] == ['--revalidate'])
