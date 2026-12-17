#!/usr/bin/env bash
# Fresh Go outcomes for Specter. Only explicit --loopback starts a fixture.
set -euo pipefail
strict=1
case "$*" in
  "") loopback=0; strict=0 ;;
  --strict) loopback=0 ;;
  --loopback) loopback=1 ;;
  *) echo 'usage: strict-coverage.sh [--strict|--loopback]' >&2; exit 2 ;;
esac
# Only this driver can select a live fixture. Drop all inherited Kensa
# settings, including fuzz targets and future opt-ins, before running tests.
ambient=("${!KENSA_@}")
if (( ${#ambient[@]} )); then
  unset -v -- "${ambient[@]}"
fi
# Lock the checkout directory itself. The result files are replaced, so
# locking either file would leave the next writer locking a different inode.
exec 9<.
flock -x 9
work=$(mktemp -d /tmp/ks.XXXXXXXX)
container=
label=
record=
remove_fixture() {
  # The daemon may have created the fixture even if its reply was lost.
  # Remove only one exact label match and confirm absence on a later read.
  local attempt found seen=
  for attempt in 1 2 3 4; do
    if found=$(timeout -k 2s 5s docker ps -aq --no-trunc --filter "label=$label"); then
      if [[ -z "$found" ]]; then
        # An empty list alone cannot settle a create with no response.
        if [[ -n "$seen" || -n "$container" ]]; then return 0; fi
      else
        [[ "$found" =~ ^[0-9a-f]{64}$ ]] || return 1
        [[ -z "$container" || "$found" == "$container" ]] || return 1
        [[ -z "$seen" || "$found" == "$seen" ]] || return 1
        seen=$found
        timeout -k 2s 5s docker rm -f "$found" >/dev/null || continue
      fi
    fi
    sleep 1
  done
  return 1
}
cleanup() {
  local rc=$?
  trap - EXIT
  trap '' INT TERM HUP
  if [[ -f "$work/suite.json" ]]; then
    if [[ -f "$work/acl.json" ]]; then
      cat "$work/acl.json" >> "$work/suite.json" || rc=1
    fi
    if [[ -f "$work/parity.json" ]]; then
      cat "$work/parity.json" >> "$work/suite.json" || rc=1
    fi
    if [[ -f "$work/ac07.json" ]]; then
      cat "$work/ac07.json" >> "$work/suite.json" || rc=1
    fi
    mv -fT -- "$work/suite.json" go-test.json || rc=1
  fi
  [[ "$work" == /tmp/ks.???????? ]] && rm -rf -- "$work" || rc=1
  if [[ -n "$label" ]]; then
    if remove_fixture; then
      rm -f -- "$record" || rc=1
    else
      printf 'Unconfirmed Docker cleanup: %s (record %s)\n' "$label" "$record" >&2
      rc=1
    fi
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

# Never read a previous checkout's results, even after an interrupted run.
rm -f -- go-test.json .specter-results.json
# The connection discipline tests that need a real sshd. In loopback mode
# they run once, against the fixture, and the suite leaves them out: Specter
# reports a criterion as skipped when any of its tests skips in any stream,
# and without an sshd three of these skip after naming their criterion.
ac07=(
  internal/transport/ssh:TestCloseBoundsStalledSocket
  internal/transport/ssh:TestCloseEndsItsMasterWhenTheSocketIsGone
  internal/transport/ssh:TestCloseLeavesReplacementMaster
  internal/transport/ssh:TestClosePreservesReplacementDirectory
  internal/transport/ssh:TestCloseWithoutAMarkEndsNothing
  internal/transport/ssh:TestConnect_RealHost_ClosePreservesReplacement
  internal/transport/ssh:TestConnect_RealHost_LateReplacement
  internal/transport/ssh:TestConnect_RealHost_UnmarkedCloseLeavesForeignMaster
  internal/transport/ssh:TestEveryConnectGetsItsOwnSocket
  internal/transport/ssh:TestMasterBindAliasRetiredUntilTerminationObserved
  internal/transport/ssh:TestPinnedRemovalRejectsSymlinkToOriginal
  internal/transport/ssh:TestSocketTagNamesTheSocket
  pkg/kensa:TestConcurrentRunsToOneHostKeepTheirOwnMasters
)
names=("${ac07[@]#*:}")
pattern=$(IFS='|'; printf '^(%s)$' "${names[*]}")
suite=(./...)
if (( loopback )); then
  suite=(-skip "$pattern" ./...)
fi
make build
go test -count=1 -json "${suite[@]}" > "$work/suite.json"
streams=(--go-test "$work/suite.json")
if (( loopback )); then
  # Unsupported publication may skip locally, but CI must exercise it.
  python3 -I - "$work/suite.json" <<'PY'
import json, sys
with open(sys.argv[1]) as stream:
    outcomes = [row["Action"] for row in map(json.loads, stream)
                if row.get("Package") == "github.com/Hanalyx/kensa/cmd/kensa"
                and row.get("Test") == "TestParityFixtureReconciliation"
                and row["Action"] in ("pass", "skip", "fail")]
if outcomes != ["pass"]:
    raise SystemExit("required parity fixture reconciliation did not pass")
PY
  # Build without a source context. Generate keys only after the build.
  image=$(docker build --quiet - <<'DOCKER'
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server python3-minimal sudo acl && \
    rm -f /etc/ssh/ssh_host_* && mkdir -p /run/sshd && install -d -m 700 /root/.ssh
CMD ["sh","-ec","ssh-keygen -A && exec /usr/sbin/sshd -D -e -o PasswordAuthentication=no -o PermitRootLogin=prohibit-password -o AllowTcpForwarding=no -o AllowAgentForwarding=no"]
DOCKER
)
  ssh-keygen -q -t ed25519 -N '' -f "$work/id" -C transient-parity
  # Record the nonsecret handle outside the temporary key directory.
  run_id=$(python3 -I -c 'import uuid; print(uuid.uuid4())')
  record=$(mktemp /tmp/kensa-parity.XXXXXXXX)
  printf 'org.hanalyx.kensa.parity=%s\n' "$run_id" > "$record"
  label="org.hanalyx.kensa.parity=$run_id"
  created=$(docker create --label "$label" --memory 1g --cpus 2 --pids-limit 256 --publish 127.0.0.1::22 "$image")
  [[ "$created" =~ ^[0-9a-f]{64}$ ]]
  container=$created
  docker start "$container" >/dev/null
  # Confirm that the same non-root account cannot write before the ACL
  # grant and can write afterwards. No host paths are mounted.
  acl_dir=/opt/kensa-acl
  docker exec "$container" install -d -o root -g root -m 0700 "$acl_dir"
  docker exec --user 65534:65534 "$container" test ! -w "$acl_dir"
  docker exec "$container" setfacl -m u:65534:rwx "$acl_dir"
  docker exec "$container" getfacl -np "$acl_dir"
  docker exec --user 65534:65534 "$container" test -w "$acl_dir"
  CGO_ENABLED=0 go test -c -o "$work/output.test" ./internal/output
  CGO_ENABLED=0 go build -o "$work/no-faccessat2" internal/output/testdata/no-faccessat2.go
  for binary in output.test no-faccessat2; do
    chmod 755 "$work/$binary"
    docker cp "$work/$binary" "$container:/opt/$binary"
  done
  go tool test2json -t -p github.com/Hanalyx/kensa/internal/output \
    docker exec --user 65534:65534 -e KENSA_TEST_ACL_DIR="$acl_dir" "$container" \
    /opt/output.test '-test.run=^TestCheckDestinationHonorsAnACLGrant$' -test.v=test2json -test.count=1 -test.timeout=30s > "$work/acl.json"
  go tool test2json -t -p github.com/Hanalyx/kensa/internal/output \
    docker exec --user 65534:65534 -e KENSA_TEST_ACL_DIR="$acl_dir" -e KENSA_TEST_ACL_ENOSYS=1 "$container" \
    /opt/no-faccessat2 >> "$work/acl.json"
  python3 -I - "$work/acl.json" <<'PY'
import json, sys
with open(sys.argv[1]) as stream:
    rows = [json.loads(line) for line in stream]
if any(row["Action"] in ("fail", "skip") for row in rows):
    raise SystemExit("ACL control failed or skipped")
for action in ("run", "pass"):
    if [r["Test"] for r in rows if r["Action"] == action and "Test" in r] != ["TestCheckDestinationHonorsAnACLGrant", "TestCheckDestinationACLGrantENOSYS"]:
        raise SystemExit("missing ACL control")
PY
  docker exec "$container" test ! -e "$acl_dir/new.json"
  streams+=(--go-test "$work/acl.json")
  # Install only this run's public key with explicit target ownership.
  docker cp "$work/id.pub" "$container:/tmp/parity.pub"
  docker exec "$container" install -o root -g root -m 0600 /tmp/parity.pub /root/.ssh/authorized_keys
  binding=$(docker port "$container" 22/tcp)
  [[ "$binding" =~ ^127\.0\.0\.1:([0-9]+)$ ]]
  port=${BASH_REMATCH[1]}
  for _ in {1..60}; do
    if docker exec "$container" test -s /run/sshd.pid; then break; fi
    sleep 1
  done
  docker exec "$container" test -s /run/sshd.pid
  # Pin the key directly from this container, with no host configuration
  # changes and no ambient SSH identities available to the client.
  public=$(docker exec "$container" cat /etc/ssh/ssh_host_ed25519_key.pub)
  printf '[127.0.0.1]:%s %s\n' "$port" "$public" > "$work/known_hosts"
  for client in ssh scp; do
    cat > "$work/$client" <<LAUNCH
#!/bin/sh
exec /usr/bin/$client -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -i "$work/id" -o UserKnownHostsFile="$work/known_hosts" -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o ForwardAgent=no -o ConnectTimeout=8 "\$@"
LAUNCH
    chmod 700 "$work/$client"
  done
  name=TestLiveAgentMode_FilePermissionsParity
  env -u SSH_AUTH_SOCK PATH="$work:$PATH" TMPDIR="$work" \
    KENSA_TEST_SSH_HOST="127.0.0.1:$port" KENSA_TEST_SSH_USER=root KENSA_TEST_AGENT_MODE=1 \
    go test -count=1 -timeout 4m -json -run "^$name$" ./cmd/kensa > "$work/parity.json"
  # Go also exits zero for an empty selection or a skipped test.
  python3 - "$work/parity.json" "$name" <<'PY'
import json, sys
path, name = sys.argv[1:]
expected = {name} | {f"{name}/agent-live-host-parity/AC-{n:02d}" for n in (2, 3, 4, 6)}
with open(path) as stream:
    rows = [json.loads(line) for line in stream]
for action in ("run", "pass"):
    tests = [r["Test"] for r in rows if r["Action"] == action and "Test" in r]
    if set(tests) != expected or len(tests) != len(expected):
        raise SystemExit(f"unexpected parity {action} events: {tests}")
if any(r["Action"] in ("skip", "fail") for r in rows):
    raise SystemExit("parity did not run cleanly")
PY
  streams+=(--go-test "$work/parity.json")
  # The connection discipline tests run against the same fixture, through
  # the same launchers, with no host configuration or ambient identity. The
  # launchers set only host-key, identity and timeout options. The
  # transport's ControlMaster, ControlPath, ProxyCommand, PermitLocalCommand
  # and LocalCommand values come after them unopposed, so each master and
  # client keeps the options and mark Kensa gives it.
  env -u SSH_AUTH_SOCK PATH="$work:$PATH" TMPDIR="$work" \
    KENSA_TEST_SSH_HOST=127.0.0.1 KENSA_TEST_SSH_PORT="$port" KENSA_TEST_SSH_USER=root KENSA_TEST_SSH_KEY="$work/id" \
    go test -count=1 -timeout 4m -json -run "$pattern" ./internal/transport/ssh ./pkg/kensa > "$work/ac07.json"
  # Every listed test must run and pass once in its own package.
  python3 -I - "$work/ac07.json" "${ac07[@]}" <<'PY'
import json, sys
path, *listed = sys.argv[1:]
expected = sorted(("github.com/Hanalyx/kensa/" + entry.partition(":")[0], entry.partition(":")[2]) for entry in listed)
if not expected:
    raise SystemExit("no connection discipline tests selected")
with open(path) as stream:
    rows = [json.loads(line) for line in stream]
for action in ("run", "pass"):
    tests = sorted((r["Package"], r["Test"]) for r in rows
                   if r["Action"] == action and "/" not in r.get("Test", "/"))
    if tests != expected:
        raise SystemExit(f"unexpected connection discipline {action} events: {tests}")
if any(r["Action"] in ("skip", "fail") for r in rows):
    raise SystemExit("connection discipline tests did not run cleanly")
PY
  streams+=(--go-test "$work/ac07.json")
fi
specter ingest "${streams[@]}" --output "$work/results.json"
mv -fT -- "$work/results.json" .specter-results.json
if (( strict )); then
  specter coverage --strict
fi
