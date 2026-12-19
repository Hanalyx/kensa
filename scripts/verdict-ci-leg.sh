#!/usr/bin/env bash
# One leg of the CI verdict comparison: scan one OS with the pull request's
# base and head, and fail on any verdict change that no Verdict-change
# trailer in the pull request's own commits explains.
#
#   scripts/verdict-ci-leg.sh OS OUT_DIR
#
# Two repositories take part. The tools repository is the one holding this
# script: it supplies this script, verdict-baseline.sh, the container helpers,
# the committed image pins, verdict-ci-paths.sh and the kensa-verdicts build
# that records and compares. The subject repository (VERDICT_SUBJECT, default
# the tools repository) supplies the commits under test: their scanners,
# their rules and their commit messages. CI runs this script from a
# worktree of the base commit with VERDICT_SUBJECT set to the merge tree, so
# a pull request cannot change the instrument that judges it.
#
# The base is HEAD^1 of the merge commit GitHub checks out for a pull request,
# so the comparison is exactly the pull request's effect on main. Both
# scanners scan fresh containers of one target image, built once from the
# committed digest. The image pull and target build are retried up to three
# times; the scans are never retried.
#
# Explanations: the Verdict-change trailers of the commits in BASE..HEAD, so
# only the pull request's own commits count; a trailer already on the base's
# history never re-arms. A trailer is
#
#   Verdict-change: RULE OS|* FROM->TO
#
# in the commit message's last paragraph, with the reason in the message.
# A Verdict-change line git does not read as a trailer, a malformed trailer, or a
# shallow history that cannot hold BASE..HEAD exits 2.
#
# The comparison is kensa-verdicts diff with -os OS (this leg's OS only),
# -require-scanned (an OS that was not scanned on both sides fails the leg;
# no explanation can stand in for a scan) and -fail-unused (a new entry that
# names this OS and covers nothing fails). A "*" trailer may cover changes on
# other legs, so each leg reports which "*" entries it used, by content key,
# in stars.txt and, under CI, as the job output stars_<os> (dots become
# underscores). The gate fails a "*" entry that no leg used.
#
# OUT_DIR receives the verdict sets, the raw scans and logs, trailers.txt,
# report.json, report.txt, stars.txt and summary.md. When
# GITHUB_STEP_SUMMARY is set the summary, which lists only the changed rules,
# is appended to it, cut at VB_SUMMARY_MAX bytes (default 65536) so a large
# diff cannot break the job summary. CI uploads nothing; run the leg locally
# for the full output.
#
# Environment: BASE and COMMIT override HEAD^1 and HEAD. VB_TRAILERS, when
# set, replaces the collected trailers with that file (a test hook).
#
# Exit status: the diff's: 0 when nothing changed or every change is
# explained, 1 for an unexplained change or a failing unused explanation, 2
# when the leg could not compare (a scan that did not complete, a build
# error, a refused trailer).
set -uo pipefail

TOOLS="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SUBJECT="${VERDICT_SUBJECT:-$TOOLS}"
OSID="${1:-}"
OUT="${2:-}"
MAX="${VB_SUMMARY_MAX:-65536}"

die() { echo "verdict-ci-leg: $*" >&2; exit 2; }

[ $# = 2 ] || die "usage: scripts/verdict-ci-leg.sh OS OUT_DIR"
[[ "$OSID" =~ ^[a-z0-9][a-z0-9.-]*$ ]] || die "OS '$OSID' is not one OS id"
[[ "$MAX" =~ ^[0-9]+$ ]] || die "VB_SUMMARY_MAX must be a byte count"
SUBJECT="$(cd "$SUBJECT" 2>/dev/null && pwd)" || die "VERDICT_SUBJECT is not a directory"
if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then die "$OUT is not empty"; fi
mkdir -p "$OUT" || die "cannot create $OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

BASE_SHA="$(git -C "$SUBJECT" rev-parse --verify --quiet "${BASE:-HEAD^1}^{commit}")" \
  || die "cannot resolve the base ${BASE:-HEAD^1}; fetch the merge commit's parents"
HEAD_SHA="$(git -C "$SUBJECT" rev-parse --verify --quiet "${COMMIT:-HEAD}^{commit}")" \
  || die "cannot resolve ${COMMIT:-HEAD}"

NTRAILERS=0

# summarize RESULT DETAIL FILE: write summary.md and append it, capped, to
# the job summary.
summarize() {
  local s="$OUT/summary.md" size
  {
    printf '### Verdict diff: %s: %s\n\n' "$OSID" "$1"
    printf 'base %s, head %s. %s\n\n' "${BASE_SHA:0:12}" "${HEAD_SHA:0:12}" "$2"
    if [ "$TOOLS" = "$SUBJECT" ]; then
      printf 'Measuring tools: the tree under test.\n\n'
    else
      printf 'Measuring tools: %s.\n\n' "$(git -C "$TOOLS" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
    fi
    printf 'Verdict-change trailers in this pull request: %s.\n\n' "$NTRAILERS"
    echo '```text'
    # A backtick in a rule's text must not close the fence.
    tr '`' "'" <"$3"
    echo '```'
  } >"$s"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    size="$(wc -c <"$s")"
    if [ "$size" -le "$MAX" ]; then
      cat "$s" >>"$GITHUB_STEP_SUMMARY"
    else
      {
        head -c "$MAX" "$s"
        printf '\n```\n\nSummary cut at %s of %s bytes. Run the leg locally for the full report (CONTRIBUTING.md, "Verdict changes").\n' \
          "$MAX" "$size"
      } >>"$GITHUB_STEP_SUMMARY"
    fi
  fi
}

# stars: report this leg as os=ID, then each "*" entry it compared as key=1
# (used) or key=0. The gate requires one os= token per OS, so a lost output
# cannot pass as "no entries".
stars() {
  local tokens="os=$OSID"
  if [ -s "$OUT/report.json" ]; then
    tokens="$tokens $(python3 -I -c '
import json, sys
r = json.load(open(sys.argv[1]))
print(" ".join("%s=%d" % (s["key"], 1 if s["used"] else 0) for s in r.get("star_use") or []))
' "$OUT/report.json")" || tokens="malformed"
    tokens="${tokens% }"
  fi
  printf '%s\n' "$tokens" >"$OUT/stars.txt"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf 'stars_%s=%s\n' "${OSID//./_}" "$tokens" >>"$GITHUB_OUTPUT"
  fi
}

# refuse MESSAGE: report a leg that cannot read its explanations.
refuse() {
  printf 'verdict-ci-leg: %s\n' "$1" >"$OUT/trailers.err"
  summarize ERROR "A Verdict-change trailer was refused." "$OUT/trailers.err"
  stars
  cat "$OUT/trailers.err" >&2
  exit 2
}

# collect: write one COMMIT<TAB>SUBJECT<TAB>VALUE line per Verdict-change
# trailer of the commits in BASE..HEAD to trailers.txt.
collect() {
  local c subject n_lines n_trailers v
  [ "$(git -C "$SUBJECT" rev-parse --is-shallow-repository)" = false ] \
    || refuse "the history is shallow, so BASE..HEAD may be incomplete; fetch it whole (fetch-depth: 0)"
  git -C "$SUBJECT" merge-base --is-ancestor "$BASE_SHA" "$HEAD_SHA" \
    || refuse "base ${BASE_SHA:0:12} is not an ancestor of ${HEAD_SHA:0:12}"
  : >"$OUT/trailers.txt"
  for c in $(git -C "$SUBJECT" rev-list "$BASE_SHA..$HEAD_SHA"); do
    subject="$(git -C "$SUBJECT" log -1 --format=%s "$c" | tr '\t' ' ')"
    n_lines="$(git -C "$SUBJECT" log -1 --format=%B "$c" | grep -ci '^verdict-change:')"
    n_trailers=0
    while IFS= read -r v; do
      [ -n "$v" ] || continue
      n_trailers=$((n_trailers + 1))
      printf '%s\t%s\t%s\n' "$c" "$subject" "$v" >>"$OUT/trailers.txt"
    done < <(git -C "$SUBJECT" log -1 --format='%(trailers:key=Verdict-change,valueonly,unfold)' "$c")
    [ "$n_lines" = "$n_trailers" ] \
      || refuse "commit ${c:0:12} has a Verdict-change line that git does not read as a valid trailer line; put it, as RULE OS FROM->TO, with any other trailers in the message's last paragraph"
  done
}

if [ -n "${VB_TRAILERS+set}" ]; then
  if [ -n "$VB_TRAILERS" ]; then cp "$VB_TRAILERS" "$OUT/trailers.txt" || die "cannot read $VB_TRAILERS"; else : >"$OUT/trailers.txt"; fi
else
  collect
fi
NTRAILERS="$(grep -c . "$OUT/trailers.txt")"

if [ -n "${VB_VERDICTS_BIN:-}" ]; then
  VERDICTS="$VB_VERDICTS_BIN"
else
  (cd "$TOOLS" && go build -o "$WORK/kensa-verdicts" ./cmd/kensa-verdicts) || die "kensa-verdicts build failed"
  VERDICTS="$WORK/kensa-verdicts"
fi

VB_VERDICTS_BIN="$VERDICTS" SUBJECT_REPO="$SUBJECT" BASE="$BASE_SHA" COMMIT="$HEAD_SHA" OS="$OSID" \
  VB_BUILD_TRIES="${VB_BUILD_TRIES:-3}" PINS= REPIN= REFRESH= \
  bash "$TOOLS/scripts/verdict-baseline.sh" "$OUT/sets" 2>&1 | tee "$OUT/baseline.log"
brc="${PIPESTATUS[0]}"
if [ "$brc" = 2 ]; then
  summarize ERROR "The scans could not start (verdict-baseline exited 2); see baseline.log." "$OUT/baseline.log"
  stars
  exit 2
fi

args=(diff -os "$OSID" -require-scanned -fail-unused -trailers "$OUT/trailers.txt")
"$VERDICTS" "${args[@]}" -format json "$OUT/sets/base" "$OUT/sets/head" >"$OUT/report.json" 2>"$WORK/json.err"
rc=$?
"$VERDICTS" "${args[@]}" "$OUT/sets/base" "$OUT/sets/head" >"$OUT/report.txt" 2>&1
trc=$?
cat "$OUT/report.txt"
[ "$rc" = "$trc" ] || rc=2
stars

case "$rc" in
  0) summarize PASS "No verdict changed, or every change is explained." "$OUT/report.txt" ;;
  1) summarize FAIL "A verdict changed without an explanation, or a new explanation for $OSID covers nothing. Add or fix a Verdict-change trailer in this pull request's commits (see CONTRIBUTING.md)." "$OUT/report.txt" ;;
  *) summarize ERROR "The leg could not compare: a side was not scanned or an input was refused. This is not a verdict change; see the leg's log above." "$OUT/report.txt" ;;
esac
exit "$rc"
