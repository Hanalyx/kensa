#!/usr/bin/env bash
# Run the concrete criteria ratchet against the revision this change must not
# exceed. A pull request compares with main. Any other event compares with the
# commit before it: BEFORE when GitHub supplies a real one, otherwise HEAD^.
#
# Usage: specter-concrete-ratchet.sh REPORT
# REPORT is the output of `specter check --concrete --json`.
# GITHUB_EVENT_NAME is required; BEFORE is optional.
set -euo pipefail
report=${1:?usage: specter-concrete-ratchet.sh REPORT}
: "${GITHUB_EVENT_NAME:?GITHUB_EVENT_NAME is required}"
before=${BEFORE:-}

if [[ "$GITHUB_EVENT_NAME" == pull_request ]]; then
  git fetch --no-tags --depth=1 origin +refs/heads/main:refs/remotes/origin/main
  ref=refs/remotes/origin/main
elif [[ -n "$before" && ! "$before" =~ ^0+$ ]]; then
  [[ "$before" =~ ^[0-9a-f]{40}$ ]] || { echo "::error::BEFORE is not a commit id: $before" >&2; exit 2; }
  git fetch --no-tags --depth=1 origin "$before"
  ref=$before
else
  head=$(git rev-parse --verify HEAD)
  git fetch --no-tags --depth=2 origin "$head"
  ref=$head^
fi

exec python3 -B "$(dirname "$0")/specter_gates.py" concrete "$report" \
  --baseline specs/concrete-baseline.txt --previous-ref "$ref"
