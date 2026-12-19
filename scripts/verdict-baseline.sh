#!/usr/bin/env bash
# Stock-image verdict baseline.
#
# Builds Kensa from one commit and scans a stock container of every supported
# OS with it, one image at a time, over the real SSH transport. Each OS yields
# one verdict file, OUT_DIR/<os>.json: every rule's verdict and a short hash of
# its detail, plus the commit, the image digest and the Kensa version. Compare
# two such sets with `kensa-verdicts diff` (make verdict-diff).
#
# A target is the stock image plus openssh-server and an ephemeral root key,
# the minimum the SSH transport needs (see scripts/lib/container-target.sh).
# Each scan runs as root without sudo, from its own working directory, so no
# transaction log is shared between targets.
#
# Every image is pinned by digest. Without PINS the tag is pulled and the
# digest it resolves to is recorded; with PINS each OS is pulled by the digest
# recorded in that earlier set, so two commits are scanned on the same bytes.
# REPIN names OSes to resolve afresh from their tag even under PINS. Only an
# OS the PINS set did not scan may be named, for example one that was skipped
# because its image did not exist yet; REPIN of a scanned OS is refused. The
# file records the repin and the digest it replaced, and the diff lists it as
# a pin change that needs an explanation.
#
# Each scan sees only the variable defaults embedded in the scanner: kensa
# runs with --config-dir pointing at an empty directory, without
# KENSA_CONFIG_DIR or XDG_CONFIG_HOME, and with HOME set to a scratch
# directory. Each file records config "embedded-defaults".
#
# The scanner's version must carry +g<first 12 characters of COMMIT>. A
# prebuilt scanner from elsewhere (VB_KENSA_BIN, a test hook) is refused
# unless VB_ALLOW_FOREIGN_BIN=1, which marks every file kensa_source
# "override"; kensa-verdicts diff refuses such sets.
#
# An OS that cannot be scanned (image missing, package install failing, sshd
# not starting, identity check failing, or a scan Kensa's output does not
# support) is written as a skipped verdict file with the reason. It is never
# left out.
#
# Usage:
#   scripts/verdict-baseline.sh OUT_DIR
#
# Environment:
#   COMMIT  commit to build and scan with (default HEAD)
#   PINS    earlier verdict set whose image digests to reuse
#   REPIN   space-separated OS ids to resolve afresh under PINS
#   OS      space-separated subset of OS ids (default: the whole matrix)
#
# Exit status: 0 when every selected OS has a verdict file (scanned or
# skipped), 1 when one could not be written, 2 for a usage or build error.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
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
PINS="${PINS:-}"
REPIN="${REPIN:-}"
SELECT="${OS:-}"
SSH_TRIES="${VB_SSH_TRIES:-60}"

die() { echo "verdict-baseline: $*" >&2; exit 2; }
say() { printf '\n== %s\n' "$*"; }

[ -n "$OUT" ] || die "usage: scripts/verdict-baseline.sh OUT_DIR"
if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then
  die "$OUT is not empty; refusing to mix verdict sets"
fi
if [ -n "$PINS" ] && [ ! -d "$PINS" ]; then die "PINS=$PINS is not a directory"; fi
if [ -n "$REPIN" ] && [ -z "$PINS" ]; then die "REPIN needs PINS: without PINS every OS is resolved afresh"; fi
for want in $REPIN; do
  found=0
  for row in "${MATRIX[@]}"; do [ "${row%%|*}" = "$want" ] && found=1; done
  [ "$found" = 1 ] || die "unknown REPIN OS id '$want'"
done
if [ -n "$SELECT" ]; then
  for want in $SELECT; do
    found=0
    for row in "${MATRIX[@]}"; do [ "${row%%|*}" = "$want" ] && found=1; done
    [ "$found" = 1 ] || die "unknown OS id '$want'"
  done
fi

SHA="$(git -C "$REPO" rev-parse --verify --quiet "${COMMIT}^{commit}")" || die "cannot resolve commit '$COMMIT'"
mkdir -p "$OUT/raw" || die "cannot create $OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d)"
RUN_ID="$$-$(date +%s)"
CURRENT=""
cleanup() {
  [ -n "$CURRENT" ] && docker rm -f "$CURRENT" >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT

say "building kensa at $SHA"
mkdir -p "$WORK/src"
git -C "$REPO" archive "$SHA" | tar -x -C "$WORK/src" || die "cannot export $SHA"
if [ -n "${VB_KENSA_BIN:-}" ]; then
  # Test hook: a prebuilt scanner. The recorded version comes from the binary.
  KENSA="$VB_KENSA_BIN"
else
  ver="$(cat "$WORK/src/VERSION" 2>/dev/null || echo unknown)+g${SHA:0:12}"
  (cd "$WORK/src" && CGO_ENABLED=0 go build -tags netgo -ldflags "-X main.version=$ver" \
      -o "$WORK/kensa" ./cmd/kensa) || die "kensa build failed at $SHA"
  KENSA="$WORK/kensa"
fi
RULES="$WORK/src/rules"
if [ -n "${VB_VERDICTS_BIN:-}" ]; then
  VERDICTS="$VB_VERDICTS_BIN"
else
  (cd "$REPO" && go build -o "$WORK/kensa-verdicts" ./cmd/kensa-verdicts) || die "kensa-verdicts build failed"
  VERDICTS="$WORK/kensa-verdicts"
fi
KVER="$("$KENSA" version 2>/dev/null | head -1)"
[ -n "$KVER" ] || die "cannot read the scanner's version"
KSRC=commit
case "$KVER" in
  *"+g${SHA:0:12}"*) ;;
  *) [ "${VB_ALLOW_FOREIGN_BIN:-}" = 1 ] \
       || die "scanner version '$KVER' lacks +g${SHA:0:12}; set VB_ALLOW_FOREIGN_BIN=1 to record an override set"
     KSRC=override
     echo "WARNING: recording an override set; kensa-verdicts diff will refuse it" ;;
esac
mkdir -p "$WORK/empty-config" || die "cannot create the empty config directory"

ssh-keygen -q -t ed25519 -N '' -f "$WORK/id" -C kensa-verdict-baseline || die "ssh-keygen failed"
ct_write_dockerfile "$WORK" dnf openssh-server || die "Dockerfile"
ct_write_dockerfile "$WORK" apt openssh-server || die "Dockerfile"

# tail1 FILE: the last non-empty line of FILE, for a skip reason.
tail1() { grep -v '^[[:space:]]*$' "$1" 2>/dev/null | tail -1 | cut -c1-300; }

# Check every REPIN before scanning anything. Only an OS that PINS did not
# scan may be re-pinned, and a PINS set that does not load stops the run.
declare -A REPIN_FROM=()
for want in $REPIN; do
  REPIN_FROM[$want]="$("$VERDICTS" repin-from "$PINS" "$want" 2>"$WORK/pin.err")" \
    || die "cannot REPIN $want: $(tail1 "$WORK/pin.err")"
done

written=0; wanted=0; failed=0
START_ALL=$(date +%s)

# provenance: the flags every verdict file carries.
provenance() {
  PROV=(-commit "$SHA" -kensa-version "$KVER" -kensa-source "$KSRC" -config embedded-defaults)
  if [ -n "$repin_from" ]; then PROV+=(-repin-from "$repin_from"); fi
  return 0
}

# skip OS IMAGE DIGEST REASON: record an OS that could not be scanned.
skip() {
  provenance
  local args=(skip -os "$1" -image "$2" "${PROV[@]}" -reason "$4" -out "$OUT/$1.json")
  [ -n "$3" ] && args+=(-digest "$3")
  if "$VERDICTS" "${args[@]}"; then written=$((written+1)); else failed=$((failed+1)); fi
}


for row in "${MATRIX[@]}"; do
  IFS='|' read -r os image pkg family version <<<"$row"
  if [ -n "$SELECT" ] && [[ " $SELECT " != *" $os "* ]]; then continue; fi
  wanted=$((wanted+1))
  t0=$(date +%s)
  say "$os ($image)"
  repo="${image%:*}"
  ref="$image"
  repin_from=""
  if [ -n "$PINS" ] && [[ " $REPIN " == *" $os "* ]]; then
    # Resolve the tag afresh and record the digest it replaces, if any.
    repin_from="${REPIN_FROM[$os]}"
    echo "  repin: $os resolves $image afresh (was ${repin_from})"
  elif [ -n "$PINS" ]; then
    if ! ref="$("$VERDICTS" pin "$PINS" "$os" 2>"$WORK/pin.err")"; then
      skip "$os" "$image" "" "no pinned digest (REPIN=$os resolves it afresh): $(tail1 "$WORK/pin.err")"; continue
    fi
  fi
  if ! docker pull -q "$ref" >"$WORK/pull.log" 2>&1; then
    skip "$os" "$image" "" "image unavailable: $(tail1 "$WORK/pull.log")"; continue
  fi
  digest="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$ref" 2>/dev/null \
            | grep -m1 "^${repo}@sha256:" | sed 's/^.*@//')"
  if [ -z "$digest" ]; then
    skip "$os" "$image" "" "no registry digest for $ref"; continue
  fi
  if [ -n "$PINS" ] && [ -z "$repin_from" ] && [ "$ref" != "$repo@$digest" ]; then
    skip "$os" "$image" "$digest" "pulled digest $digest differs from pin $ref"; continue
  fi
  tag="kensa-vb-$os-$RUN_ID"
  if ! docker build -q --build-arg BASE="$repo@$digest" -t "$tag" \
        -f "$WORK/Dockerfile.$pkg" "$WORK" >"$OUT/raw/$os.build.log" 2>&1; then
    skip "$os" "$image" "$digest" "cannot prepare SSH target: $(tail1 "$OUT/raw/$os.build.log")"; continue
  fi
  host="kvb-${os//./-}-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
  CURRENT="$tag"
  if ! docker run -d --name "$tag" --hostname "$host" -p 127.0.0.1::22 "$tag" >"$WORK/run.log" 2>&1; then
    skip "$os" "$image" "$digest" "container did not start: $(tail1 "$WORK/run.log")"
    docker rm -f "$tag" >/dev/null 2>&1; docker rmi -f "$tag" >/dev/null 2>&1; CURRENT=""; continue
  fi
  port="$(docker port "$tag" 22/tcp 2>/dev/null | grep -m1 '^127\.0\.0\.1:' | sed 's/.*://')"
  reason=""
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
    mkdir -p "$WORK/state-$os"
    s0=$(date +%s)
    # Only the scanner's embedded variable defaults: an empty --config-dir
    # wins over every other source, and the environment and HOME that the
    # fallback chain reads are cleared as well.
    (cd "$WORK/state-$os" && unset KENSA_CONFIG_DIR XDG_CONFIG_HOME && HOME="$WORK/state-$os" \
       ct_scan "$KENSA" "$port" "$WORK/id" "$RULES" \
        "$OUT/raw/$os.scan.json" "$OUT/raw/$os.scan.err" --config-dir "$WORK/empty-config")
    scan_rc=$?
    echo "  scan exit $scan_rc in $(( $(date +%s) - s0 ))s"
    got="$(ct_ssh "$port" "$WORK/id" cat /proc/sys/kernel/hostname 2>/dev/null)"
    if [ "$scan_rc" != 0 ]; then
      reason="kensa check exited $scan_rc: $(tail1 "$OUT/raw/$os.scan.err")"
    elif [ -n "$(ls -A "$WORK/empty-config")" ]; then
      reason="the empty config directory was written to during the scan"
    elif [ "$got" != "$host" ]; then
      reason="identity check after scan failed: port $port answered as '$got', expected '$host'"
    elif [ ! -s "$OUT/raw/$os.scan.json" ]; then
      reason="scan wrote no output: $(tail1 "$OUT/raw/$os.scan.err")"
    elif provenance && ! "$VERDICTS" record -os "$os" -image "$image" -digest "$digest" "${PROV[@]}" \
           -scan "$OUT/raw/$os.scan.json" \
           -expect-family "$family" -expect-version "$version" \
           -out "$OUT/$os.json" 2>"$WORK/record.err"; then
      reason="scan output refused: $(tail1 "$WORK/record.err")"
    else
      written=$((written+1))
    fi
  fi
  [ -n "$reason" ] && skip "$os" "$image" "$digest" "$reason"
  docker rm -f "$tag" >/dev/null 2>&1
  docker rmi -f "$tag" >/dev/null 2>&1
  CURRENT=""
  echo "  $os done in $(( $(date +%s) - t0 ))s"
done

say "summary"
echo "  commit:  $SHA"
echo "  kensa:   $KVER ($KSRC)"
echo "  written: $written of $wanted in $(( $(date +%s) - START_ALL ))s"
grep -l '"status": "skipped"' "$OUT"/*.json 2>/dev/null | while read -r f; do
  echo "  skipped: $(basename "$f" .json)"
done
[ "$failed" = 0 ] && [ "$written" = "$wanted" ] || exit 1
exit 0
