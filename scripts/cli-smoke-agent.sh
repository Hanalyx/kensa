#!/usr/bin/env bash
# Run from the repository root with bin/kensa built.
set -euo pipefail

# Payload frame, schema 1, correlation 42, heartbeat (field 13), token 77.
# Send fields out of order so copying the request bytes cannot pass as an ack.
# One extra byte detects surplus output while bounding the captured reply.
reply=$(printf '\x01\x00\x00\x00\x08\x10\x2a\x08\x01\x6a\x02\x08\x4d' |
    timeout -k 1 10 bin/kensa agent --stdio |
    head -c 14 | od -An -tx1 -v | tr -d '[:space:]')
if [[ $reply != 01000000080801102a6a02084d ]]; then
    echo "Unexpected heartbeat response: $reply" >&2
    exit 1
fi
