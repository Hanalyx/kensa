#!/usr/bin/env bash
# Decides what the CI verdict comparison needs from a pull request's changed
# files. Used by the verdict jobs in .github/workflows/ci.yml.
#
#   verdict-ci-paths.sh scan BASE HEAD     prints true or false
#   verdict-ci-paths.sh classify           reads paths on stdin, prints true or false
#
# scan prints false only when every changed file is on the list below, which
# holds paths that cannot change what kensa check reports: documentation,
# specs, Go tests and their fixtures, the man page, workflow notes, and GitHub
# configuration other than ci.yml. Nothing under rules/ is on the list.
# Every other path, including one this list has never heard of, prints true,
# and so does an empty change: when in doubt the scans run.
#
# Exit status: 0 on success, 2 on a usage or git error.
set -uo pipefail

die() { echo "verdict-ci-paths: $*" >&2; exit 2; }

# skippable PATH: succeeds when PATH cannot change a verdict.
skippable() {
  case "$1" in
    # Everything under rules/ can reach a scan: kensa check --rules-dir loads
    # every *.yml at any depth, testdata included, and the rules package
    # ships the same tree. No skip arm below may apply there.
    rules/*) return 1 ;;
    .github/workflows/ci.yml) return 1 ;;
    docs/*|specs/*|man/*|.workflow/*|.github/*) return 0 ;;
    *.md|*_test.go) return 0 ;;
    testdata/*|*/testdata/*) return 0 ;;
  esac
  return 1
}

classify() {
  local path any=0
  # The || keeps a last line that has no newline: dropping it would skip
  # the scans for a path nobody classified.
  while IFS= read -r path || [ -n "$path" ]; do
    [ -n "$path" ] || continue
    any=1
    if ! skippable "$path"; then echo true; return 0; fi
  done
  if [ "$any" = 0 ]; then echo true; else echo false; fi
}

changed() {
  git diff --no-renames --name-only "$1" "$2" -- || die "git diff $1 $2 failed"
}

case "${1:-}" in
  classify)
    [ $# = 1 ] || die "usage: verdict-ci-paths.sh classify < paths"
    classify ;;
  scan)
    [ $# = 3 ] || die "usage: verdict-ci-paths.sh scan BASE HEAD"
    files="$(changed "$2" "$3")" || exit 2
    printf '%s\n' "$files" | classify ;;
  *)
    die "usage: verdict-ci-paths.sh scan BASE HEAD, or classify < paths" ;;
esac
