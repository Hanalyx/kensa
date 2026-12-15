#!/usr/bin/env bash
set -euo pipefail

if (( EUID == 0 )); then
    echo "Run test-no-pidfd as a non-root user." >&2
    exit 1
fi

# Keep Git metadata, private files, credentials and caches outside Docker.
# The source scan needs go.mod and the module's production Go files.
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
git ls-files -z -- go.mod '*.go' ':!*_test.go' |
    xargs -0 cp --parents --no-dereference -t "$fixture"
export CGO_ENABLED=0
go test -c -o "$fixture/ownedexec.test" ./internal/agent/ownedexec
go test -c -o "$fixture/systemd.test" ./internal/agent/systemd
go build -o "$fixture/no-pidfd" internal/agent/ownedexec/testdata/no-pidfd.go

docker run --rm --init --network none --read-only --user "$(id -u):$(id -g)" \
    --cap-drop ALL --security-opt no-new-privileges \
    --cpus 2 --memory 1g --memory-swap 1g --pids-limit 256 \
    --tmpfs /tmp:rw,nosuid,nodev,size=128m --log-driver none \
    --mount "type=bind,src=$fixture,dst=/fixture,readonly" -w /fixture \
    -e HOME=/tmp -e GOMAXPROCS=2 -e KENSA_OWNED_LIVE_NO_PIDFD=1 \
    "$1" /bin/sh -ec '/fixture/no-pidfd && /fixture/no-pidfd systemd'
