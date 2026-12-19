#!/usr/bin/env bash
# Stock-image verdict baseline.
#
# Builds Kensa from one commit and scans a stock container of every supported
# OS with it, one image at a time, over the real SSH transport. Each OS yields
# one verdict file, OUT_DIR/<os>.json: every rule's verdict and a short hash of
# its detail, plus the commit, the image digest and the Kensa version. Compare
# two such sets with `kensa-verdicts diff` (make verdict-diff).
#
# With BASE set, the script builds a second scanner from BASE and scans every
# selected OS with both, writing OUT_DIR/base/<os>.json and
# OUT_DIR/head/<os>.json. Each OS's target image is built once and each
# scanner gets a fresh container started from it, so the two scans see the
# same packages. CI uses this to compare a pull request with its base.
#
# A target is the stock image plus openssh-server and an ephemeral root key,
# the minimum the SSH transport needs (see scripts/lib/container-target.sh).
# Each scan runs as root without sudo, from its own working directory, so no
# transaction log is shared between targets.
#
# Every image is pinned by digest. By default each OS is pulled by the digest
# committed in scripts/verdict-images.txt (IMAGES names another file), and the
# OS is skipped when the pulled digest differs. REFRESH=1 instead resolves each
# tag afresh and records the digest it resolves to; it is how the committed
# pins are moved. With PINS each OS is pulled by the digest recorded in that
# earlier set, so two commits are scanned on the same bytes. REPIN names OSes
# to resolve afresh from their tag even under PINS. Only an OS the PINS set
# did not scan may be named, for example one that was skipped because its
# image did not exist yet; REPIN of a scanned OS is refused. The file records
# the repin and the digest it replaced, and the diff lists it as a pin change
# that needs an explanation.
#
# Pulling the image and building the target are retried up to VB_BUILD_TRIES
# times (default 1), so a flaky package mirror does not fail a run. A scan is
# never retried: a scan that goes wrong is recorded as a skip.
#
# Each scan sees only the variable defaults embedded in the scanner: kensa
# runs with --config-dir pointing at an empty directory, without
# KENSA_CONFIG_DIR or XDG_CONFIG_HOME, and with HOME set to a scratch
# directory. Each file records config "embedded-defaults".
#
# The scanner's version must carry +g<first 12 characters of its commit>. A
# prebuilt scanner from elsewhere (VB_KENSA_BIN, and VB_BASE_KENSA_BIN for
# BASE; test hooks) is refused unless VB_ALLOW_FOREIGN_BIN=1, which marks
# every file kensa_source "override"; kensa-verdicts diff refuses such sets.
#
# An OS that cannot be scanned (image missing, package install failing, sshd
# not starting, identity check failing, or a scan Kensa's output does not
# support) is written as a skipped verdict file with the reason. It is never
# left out.
#
# The commits to scan come from SUBJECT_REPO, which defaults to the repository
# holding this script. Everything that measures (this script, the container
# helpers, kensa-verdicts and the committed pins) comes from the repository
# holding this script. CI runs this script from a worktree of the base commit
# with SUBJECT_REPO set to the pull request's merge tree, so a pull request
# cannot change how its own verdicts are recorded.
#
# Usage:
#   scripts/verdict-baseline.sh OUT_DIR
#
# Environment:
#   SUBJECT_REPO  repository the commits come from (default: this one)
#   COMMIT  commit to build and scan with (default HEAD)
#   BASE    a second commit to scan with, into OUT_DIR/base (COMMIT goes to
#           OUT_DIR/head); not combined with PINS, REPIN or REFRESH
#   IMAGES  file of committed pins (default scripts/verdict-images.txt)
#   REFRESH 1 to resolve every tag afresh instead of using IMAGES
#   PINS    earlier verdict set whose image digests to reuse
#   REPIN   space-separated OS ids to resolve afresh under PINS
#   OS      space-separated subset of OS ids (default: the whole matrix)
#
# Exit status: 0 when every selected OS has a verdict file (scanned or
# skipped) for every scanner, 1 when one could not be written, 2 for a usage
# or build error.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SUBJECT="${SUBJECT_REPO:-$REPO}"
# shellcheck source=scripts/lib/container-target.sh
. "$REPO/scripts/lib/container-target.sh"

# os-id|image|package manager|os-release ID|VERSION_ID or major release
MATRIX=(
  "rhel-8|redhat/ubi8:latest|dnf|rhel|8"
  "rhel-9|redhat/ubi9:latest|dnf|rhel|9"
  "rhel-10|redhat/ubi10:latest|dnf|rhel|10"
  "rocky-8|rockylinux/rockylinux:8|dnf|rocky|8"
  "rocky-9|rockylinux/rockylinux:9|dnf|rocky|9"
  "rocky-10|rockylinux/rockylinux:10|dnf|rocky|10"
  "alma-8|almalinux:8|dnf|almalinux|8"
  "alma-9|almalinux:9|dnf|almalinux|9"
  "alma-10|almalinux:10|dnf|almalinux|10"
  "oracle-8|oraclelinux:8|dnf|ol|8"
  "oracle-9|oraclelinux:9|dnf|ol|9"
  "oracle-10|oraclelinux:10|dnf|ol|10"
  "ubuntu-22.04|ubuntu:22.04|apt|ubuntu|22.04"
  "ubuntu-24.04|ubuntu:24.04|apt|ubuntu|24.04"
  "ubuntu-26.04|ubuntu:26.04|apt|ubuntu|26.04"
)

OUT="${1:-}"
COMMIT="${COMMIT:-HEAD}"
BASE="${BASE:-}"
IMAGES="${IMAGES:-$REPO/scripts/verdict-images.txt}"
REFRESH="${REFRESH:-}"
PINS="${PINS:-}"
REPIN="${REPIN:-}"
SELECT="${OS:-}"
SSH_TRIES="${VB_SSH_TRIES:-60}"
BUILD_TRIES="${VB_BUILD_TRIES:-1}"
RETRY_SLEEP="${VB_RETRY_SLEEP:-10}"

die() { echo "verdict-baseline: $*" >&2; exit 2; }
say() { printf '\n== %s\n' "$*"; }

[ -n "$OUT" ] || die "usage: scripts/verdict-baseline.sh OUT_DIR"
if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then
  die "$OUT is not empty; refusing to mix verdict sets"
fi
case "$REFRESH" in ""|1) ;; *) die "REFRESH must be 1 or empty, not '$REFRESH'";; esac
case "$BUILD_TRIES" in [1-9]) ;; *) die "VB_BUILD_TRIES must be 1 to 9, not '$BUILD_TRIES'";; esac
case "$RETRY_SLEEP" in [0-9]|[0-9][0-9]) ;; *) die "VB_RETRY_SLEEP must be 0 to 99, not '$RETRY_SLEEP'";; esac
if [ -n "$REFRESH" ] && [ -n "$PINS" ]; then die "REFRESH and PINS conflict: PINS reuses an earlier set's digests"; fi
if [ -n "$BASE" ] && [ -n "$PINS$REPIN$REFRESH" ]; then
  die "BASE compares two commits on the committed images; it does not take PINS, REPIN or REFRESH"
fi
if [ -n "$PINS" ] && [ ! -d "$PINS" ]; then die "PINS=$PINS is not a directory"; fi
if [ -n "$REPIN" ] && [ -z "$PINS" ]; then die "REPIN needs PINS: without PINS every OS is resolved from IMAGES"; fi

# matrix_image ID: the image tag the matrix scans for ID; fails for an unknown id.
matrix_image() {
  local row
  for row in "${MATRIX[@]}"; do
    if [ "${row%%|*}" = "$1" ]; then echo "$row" | cut -d'|' -f2; return 0; fi
  done
  return 1
}
for want in $REPIN; do matrix_image "$want" >/dev/null || die "unknown REPIN OS id '$want'"; done
for want in $SELECT; do matrix_image "$want" >/dev/null || die "unknown OS id '$want'"; done

# Committed pins: every matrix OS exactly once, with the matrix's tag and a
# well-formed digest. A file that does not match the matrix stops the run.
declare -A PIN=()
if [ -z "$PINS" ] && [ -z "$REFRESH" ]; then
  [ -r "$IMAGES" ] || die "cannot read IMAGES=$IMAGES"
  while read -r id tag digest extra; do
    case "$id" in ''|'#'*) continue;; esac
    [ -z "$extra" ] || die "$IMAGES: the line for '$id' has more than three fields"
    want_tag="$(matrix_image "$id")" || die "$IMAGES: unknown OS id '$id'"
    [ -z "${PIN[$id]:-}" ] || die "$IMAGES: '$id' appears more than once"
    [ "$tag" = "$want_tag" ] || die "$IMAGES: '$id' names $tag, the matrix scans $want_tag"
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "$IMAGES: '$id' digest '$digest' is not sha256:<64 hex>"
    PIN[$id]="$digest"
  done <"$IMAGES"
  for row in "${MATRIX[@]}"; do
    [ -n "${PIN[${row%%|*}]:-}" ] || die "$IMAGES: no pin for ${row%%|*}"
  done
fi

SHA="$(git -C "$SUBJECT" rev-parse --verify --quiet "${COMMIT}^{commit}")" || die "cannot resolve commit '$COMMIT'"
if [ -n "$BASE" ]; then
  BASE_SHA="$(git -C "$SUBJECT" rev-parse --verify --quiet "${BASE}^{commit}")" || die "cannot resolve BASE '$BASE'"
  SIDES=(base head)
else
  SIDES=(head)
fi
mkdir -p "$OUT/raw" || die "cannot create $OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d)"
RUN_ID="$$-$(date +%s)"
CURRENT=""
CURRENT_IMG=""
cleanup() {
  [ -n "$CURRENT" ] && docker rm -f "$CURRENT" >/dev/null 2>&1
  [ -n "$CURRENT_IMG" ] && docker rmi -f "$CURRENT_IMG" >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT

declare -A S_SHA=() S_KENSA=() S_KVER=() S_KSRC=() S_RULES=() S_DIR=() S_RAW=()

# build_scanner SIDE COMMIT_SHA HOOK_BIN: build (or take) the scanner for SIDE
# and check that its version names the commit.
build_scanner() {
  local side="$1" sha="$2" hook="$3" src="$WORK/src-$1" ver kver
  say "building the $side scanner at $sha"
  mkdir -p "$src"
  git -C "$SUBJECT" archive "$sha" | tar -x -C "$src" || die "cannot export $sha"
  if [ -n "$hook" ]; then
    # Test hook: a prebuilt scanner. The recorded version comes from the binary.
    S_KENSA[$side]="$hook"
  else
    ver="$(cat "$src/VERSION" 2>/dev/null || echo unknown)+g${sha:0:12}"
    (cd "$src" && CGO_ENABLED=0 go build -tags netgo -ldflags "-X main.version=$ver" \
        -o "$WORK/kensa-$side" ./cmd/kensa) || die "kensa build failed at $sha"
    S_KENSA[$side]="$WORK/kensa-$side"
  fi
  S_SHA[$side]="$sha"
  S_RULES[$side]="$src/rules"
  kver="$("${S_KENSA[$side]}" version 2>/dev/null | head -1)"
  [ -n "$kver" ] || die "cannot read the $side scanner's version"
  S_KVER[$side]="$kver"
  S_KSRC[$side]=commit
  case "$kver" in
    *"+g${sha:0:12}"*) ;;
    *) [ "${VB_ALLOW_FOREIGN_BIN:-}" = 1 ] \
         || die "scanner version '$kver' lacks +g${sha:0:12}; set VB_ALLOW_FOREIGN_BIN=1 to record an override set"
       S_KSRC[$side]=override
       echo "WARNING: recording an override set; kensa-verdicts diff will refuse it" ;;
  esac
}

if [ -n "$BASE" ]; then
  build_scanner base "$BASE_SHA" "${VB_BASE_KENSA_BIN:-}"
  build_scanner head "$SHA" "${VB_KENSA_BIN:-}"
  for side in base head; do
    S_DIR[$side]="$OUT/$side"; S_RAW[$side]="$OUT/raw/$side."
    mkdir -p "${S_DIR[$side]}" || die "cannot create ${S_DIR[$side]}"
  done
else
  build_scanner head "$SHA" "${VB_KENSA_BIN:-}"
  S_DIR[head]="$OUT"; S_RAW[head]="$OUT/raw/"
fi
if [ -n "${VB_VERDICTS_BIN:-}" ]; then
  VERDICTS="$VB_VERDICTS_BIN"
else
  (cd "$REPO" && go build -o "$WORK/kensa-verdicts" ./cmd/kensa-verdicts) || die "kensa-verdicts build failed"
  VERDICTS="$WORK/kensa-verdicts"
fi
mkdir -p "$WORK/empty-config" || die "cannot create the empty config directory"

ssh-keygen -q -t ed25519 -N '' -f "$WORK/id" -C kensa-verdict-baseline || die "ssh-keygen failed"
ct_write_dockerfile "$WORK" dnf openssh-server || die "Dockerfile"
ct_write_dockerfile "$WORK" apt openssh-server || die "Dockerfile"

# tail1 FILE: the last non-empty line of FILE, for a skip reason.
tail1() { grep -v '^[[:space:]]*$' "$1" 2>/dev/null | tail -1 | cut -c1-300; }

# retry LOG CMD...: run CMD up to BUILD_TRIES times, its output in LOG. Only
# image pulls and target builds are retried, never a scan.
retry() {
  local log="$1" try; shift
  for try in $(seq 1 "$BUILD_TRIES"); do
    "$@" >"$log" 2>&1 && return 0
    if [ "$try" -lt "$BUILD_TRIES" ]; then
      echo "  attempt $try of $BUILD_TRIES failed: $(tail1 "$log"); retrying in $((RETRY_SLEEP * try))s"
      sleep $((RETRY_SLEEP * try))
    fi
  done
  return 1
}

# Check every REPIN before scanning anything. Only an OS that PINS did not
# scan may be re-pinned, and a PINS set that does not load stops the run.
declare -A REPIN_FROM=()
for want in $REPIN; do
  REPIN_FROM[$want]="$("$VERDICTS" repin-from "$PINS" "$want" 2>"$WORK/pin.err")" \
    || die "cannot REPIN $want: $(tail1 "$WORK/pin.err")"
done

written=0; wanted=0; failed=0
START_ALL=$(date +%s)

# provenance SIDE: the flags every verdict file of SIDE carries.
provenance() {
  PROV=(-commit "${S_SHA[$1]}" -kensa-version "${S_KVER[$1]}" -kensa-source "${S_KSRC[$1]}" -config embedded-defaults)
  if [ -n "$repin_from" ]; then PROV+=(-repin-from "$repin_from"); fi
  return 0
}

# skip SIDE OS IMAGE DIGEST REASON: record an OS that could not be scanned.
skip() {
  provenance "$1"
  local args=(skip -os "$2" -image "$3" "${PROV[@]}" -reason "$5" -out "${S_DIR[$1]}/$2.json")
  [ -n "$4" ] && args+=(-digest "$4")
  if "$VERDICTS" "${args[@]}"; then written=$((written+1)); else failed=$((failed+1)); fi
}

# skip_all OS IMAGE DIGEST REASON: record the OS as skipped for every scanner.
skip_all() {
  local side
  for side in "${SIDES[@]}"; do skip "$side" "$@"; done
}

# scan_side SIDE: start a fresh container from the built target, scan it with
# SIDE's scanner and record the result, or a skip with the reason.
scan_side() {
  local side="$1" raw="${S_RAW[$1]}" host port got reason="" scan_rc s0
  host="kvb-${os//./-}-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
  CURRENT="$tag"
  if ! docker run -d --name "$tag" --hostname "$host" -p 127.0.0.1::22 "$tag" >"$WORK/run.log" 2>&1; then
    skip "$side" "$os" "$image" "$digest" "container did not start: $(tail1 "$WORK/run.log")"
    docker rm -f "$tag" >/dev/null 2>&1; CURRENT=""; return
  fi
  port="$(docker port "$tag" 22/tcp 2>/dev/null | grep -m1 '^127\.0\.0\.1:' | sed 's/.*://')"
  if [ -z "$port" ]; then
    reason="no published SSH port"
  elif ! ct_wait_ssh "$WORK/id" "$SSH_TRIES" "$port"; then
    reason="sshd did not accept the key within ${SSH_TRIES}s"
  else
    # The port must answer as this container, not a stale or shared one.
    got="$(ct_ssh "$port" "$WORK/id" cat /proc/sys/kernel/hostname 2>/dev/null)"
    if [ "$got" != "$host" ]; then
      reason="identity check failed: port $port answered as '$got', expected '$host'"
    fi
  fi
  if [ -z "$reason" ]; then
    mkdir -p "$WORK/state-$side-$os"
    s0=$(date +%s)
    # Only the scanner's embedded variable defaults: an empty --config-dir
    # wins over every other source, and the environment and HOME that the
    # fallback chain reads are cleared as well.
    (cd "$WORK/state-$side-$os" && unset KENSA_CONFIG_DIR XDG_CONFIG_HOME && HOME="$WORK/state-$side-$os" \
       ct_scan "${S_KENSA[$side]}" "$port" "$WORK/id" "${S_RULES[$side]}" \
        "${raw}$os.scan.json" "${raw}$os.scan.err" --config-dir "$WORK/empty-config")
    scan_rc=$?
    echo "  $side scan exit $scan_rc in $(( $(date +%s) - s0 ))s"
    got="$(ct_ssh "$port" "$WORK/id" cat /proc/sys/kernel/hostname 2>/dev/null)"
    if [ "$scan_rc" != 0 ]; then
      reason="kensa check exited $scan_rc: $(tail1 "${raw}$os.scan.err")"
    elif [ -n "$(ls -A "$WORK/empty-config")" ]; then
      reason="the empty config directory was written to during the scan"
    elif [ "$got" != "$host" ]; then
      reason="identity check after scan failed: port $port answered as '$got', expected '$host'"
    elif [ ! -s "${raw}$os.scan.json" ]; then
      reason="scan wrote no output: $(tail1 "${raw}$os.scan.err")"
    elif provenance "$side" && ! "$VERDICTS" record -os "$os" -image "$image" -digest "$digest" "${PROV[@]}" \
           -scan "${raw}$os.scan.json" \
           -expect-family "$family" -expect-version "$version" \
           -out "${S_DIR[$side]}/$os.json" 2>"$WORK/record.err"; then
      reason="scan output refused: $(tail1 "$WORK/record.err")"
    else
      written=$((written+1))
    fi
  fi
  [ -n "$reason" ] && skip "$side" "$os" "$image" "$digest" "$reason"
  docker rm -f "$tag" >/dev/null 2>&1
  CURRENT=""
}

for row in "${MATRIX[@]}"; do
  IFS='|' read -r os image pkg family version <<<"$row"
  if [ -n "$SELECT" ] && [[ " $SELECT " != *" $os "* ]]; then continue; fi
  wanted=$((wanted + ${#SIDES[@]}))
  t0=$(date +%s)
  say "$os ($image)"
  repo="${image%:*}"
  ref="$image"
  repin_from=""
  pinned=""
  if [ -n "$PINS" ] && [[ " $REPIN " == *" $os "* ]]; then
    # Resolve the tag afresh and record the digest it replaces, if any.
    repin_from="${REPIN_FROM[$os]}"
    echo "  repin: $os resolves $image afresh (was ${repin_from})"
  elif [ -n "$PINS" ]; then
    if ! ref="$("$VERDICTS" pin "$PINS" "$os" 2>"$WORK/pin.err")"; then
      skip_all "$os" "$image" "" "no pinned digest (REPIN=$os resolves it afresh): $(tail1 "$WORK/pin.err")"; continue
    fi
    pinned="$ref"
  elif [ -z "$REFRESH" ]; then
    ref="$repo@${PIN[$os]}"
    pinned="$ref"
  fi
  if ! retry "$WORK/pull.log" docker pull -q "$ref"; then
    skip_all "$os" "$image" "" "image unavailable: $(tail1 "$WORK/pull.log")"; continue
  fi
  digest="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$ref" 2>/dev/null \
            | grep -m1 "^${repo}@sha256:" | sed 's/^.*@//')"
  if [ -z "$digest" ]; then
    skip_all "$os" "$image" "" "no registry digest for $ref"; continue
  fi
  if [ -n "$pinned" ] && [ "$pinned" != "$repo@$digest" ]; then
    skip_all "$os" "$image" "$digest" "pulled digest $digest differs from pin $pinned"; continue
  fi
  tag="kensa-vb-$os-$RUN_ID"
  CURRENT_IMG="$tag"
  if ! retry "$OUT/raw/$os.build.log" docker build -q --build-arg BASE="$repo@$digest" -t "$tag" \
        -f "$WORK/Dockerfile.$pkg" "$WORK"; then
    skip_all "$os" "$image" "$digest" "cannot prepare SSH target: $(tail1 "$OUT/raw/$os.build.log")"
    CURRENT_IMG=""; continue
  fi
  for side in "${SIDES[@]}"; do scan_side "$side"; done
  docker rmi -f "$tag" >/dev/null 2>&1
  CURRENT_IMG=""
  echo "  $os done in $(( $(date +%s) - t0 ))s"
done

say "summary"
for side in "${SIDES[@]}"; do
  echo "  $side commit: ${S_SHA[$side]}"
  echo "  $side kensa:  ${S_KVER[$side]} (${S_KSRC[$side]})"
  grep -l '"status": "skipped"' "${S_DIR[$side]}"/*.json 2>/dev/null | while read -r f; do
    echo "  $side skipped: $(basename "$f" .json)"
  done
done
echo "  written: $written of $wanted in $(( $(date +%s) - START_ALL ))s"
[ "$failed" = 0 ] && [ "$written" = "$wanted" ] || exit 1
exit 0
