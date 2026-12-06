# 05 · Rollback and history

_Applies to: Kensa v0.9.0. Last updated 2026-08-03._

Every `kensa remediate` writes what it did to a durable transaction log
(SQLite). That log is what makes a remediation reversible, what crash
recovery replays, and what you query to audit a host over time. This
chapter covers the four commands built on it:

- [`rollback`](#rollback-undo-a-remediation): undo committed transactions
- [`recover`](#recover-crash-recovery): repair an interrupted run
- [`history`](#history-query-the-transaction-log): query the log
- [`diff`](#diff-drift-between-two-sessions): compare two scans

It also explains [how a transaction reaches its terminal
status](#how-a-transaction-reaches-its-terminal-status).

---

## How a transaction reaches its terminal status

A `remediate` runs each rule as one **transaction**, the four-phase Kensa
operation (capture, apply, validate, then commit or roll back). The
terminal status the transaction lands in is what the log records:

| Status | How it gets there |
|---|---|
| `committed` | Every apply step succeeded and every validator passed. The host is in the target state; the signed evidence envelope (the Ed25519-signed record of what the transaction did) is persisted. This is the status `rollback` reverses. |
| `rolled_back` | The engine began reversing in the **same run**, and three things held: no apply step failed, every reversed step reported `Success: true` with no partial restore, and no successful non-capturable step was left behind. The host is back in its exact pre-change state. |
| `partially_applied` | The same conditions on apply and reversal held, but a `transactional: false` rule ran at least one non-capturable step that succeeded and cannot be reversed. Those steps keep their per-step `Stranded` flags, which say which ones. |
| `errored` | A phase could not complete within the deadline, or a terminal step (signing or persistence) failed. `HostUnchanged` distinguishes an abort that never mutated the host. |
| `rollback_failed` | The host is in an unconfirmed state, for either of two reasons. **An apply step failed.** The engine does not reverse a step whose own apply failed, and it cannot know what that step changed before failing, so its effects are unresolved; earlier successful capturable steps are still reversed. **Or a reversed step reported failure or a partial restore.** Either reason wins over `partially_applied`, and any successful non-capturable step keeps its `Stranded` flag. Recapture is recorded per reversed step for the audit record and does not decide this status. |
| `recovered` | An interrupted transaction (the process died after pre-state was persisted but before any terminal record) was reversed out-of-band by [`kensa recover`](#recover-crash-recovery). |

The key distinction: **`rolled_back`** is the engine undoing a failure
*within the same remediate run*; **`kensa rollback`** is you reversing a
*committed* transaction later; **`recovered`** is `kensa recover`
cleaning up a *crash*.

A capturable mechanism writes its pre-state to durable storage **before**
any host change, which is what lets rollback and recovery restore the
host. A `transactional: false` rule captures nothing, so it is outside
the reversal guarantee (see [10 · Mechanisms](10-mechanisms.md)).

---

## `rollback`: undo a remediation

`kensa rollback` reverses already-**committed** transactions using their
captured pre-state. Pick exactly one mode.

### Read-only modes (no host needed)

```bash
kensa rollback --list
kensa rollback --info <session-id> --detail
```

| Flag | Meaning |
|---|---|
| `--list` | List rollback-able sessions (those with committed transactions). |
| `--info SESSION_ID` | Show a session's detail (its transactions and their statuses). |
| `--detail` | Modifier: add a per-step breakdown. Composes with `--list` and `--info` (not with `--start`/`--txn`). |

Both `kensa remediate` and `kensa check --store` group their transactions into
a rollback-able session. To roll back a remediation you ran on the CLI, find
its session ID with `kensa list sessions` (the `session_id` column) and use
`rollback --start` (below); `rollback --list` shows the sessions that have
committed transactions to reverse. The per-transaction mode `--txn` remains as
a fallback for reversing a single transaction by UUID (from `kensa history`).

### Executing a rollback (host required)

```bash
# Reverse every committed transaction in a session:
kensa rollback --start <session-id> -H rhel9-host.example.com -u admin --sudo

# Legacy: reverse a single transaction by UUID:
kensa rollback --txn <txn-uuid> -H rhel9-host.example.com -u admin --sudo
```

| Flag | Meaning |
|---|---|
| `--start SESSION_ID` | Execute rollback for **every** committed transaction in the session. Needs `--host`. |
| `-T, --txn TXN_UUID` | Legacy: roll back a single transaction by UUID. Needs `--host`. |

`--start` reverses a whole **session** and is the primary path, including for
a `kensa remediate` you ran on the CLI, which records a session you can find
with `kensa list sessions`. The binary's help labels `--txn` as *legacy*: it
reverses a single transaction by UUID (from `kensa history`), a fallback for
undoing one transaction rather than the whole session. Both connect to the host,
so they take the
same target flags as `check`/`remediate`: `-H/--host` (required here),
`-u/--user`, `-k/--key`, `-P/--port`, `--sudo`, `--sudo-password`
(and `KENSA_SUDO_PASSWORD`), `--strict-host-keys`/`--no-strict-host-keys`.

Output: `--format text` (default) or `json`; `-q/--quiet` suppresses it.

> What rollback restores depends on the mechanism. File mechanisms
> restore byte-for-byte; reversible mechanisms restore the captured state
> and verify it (a runtime aspect may need a restart or reboot, reported
> as a partial restore); best-effort mechanisms restore through the
> host's own tool. See the reversal-level table in
> [10 · Mechanisms](10-mechanisms.md).

---

## `recover`: interrupted transactions

An unfinished transaction has a recovery journal entry but no terminal
record. `kensa recover --host HOST` restores those entries from captured
pre-state, subject to identity checks and the exclusive recovery lock.
It never selects a terminal outcome, including rollback_failed or
partially_applied. Those remain operator decisions through `kensa rollback --txn`;
manual rollback keeps the existing failed-step skip.

Detected unknown quiescence refuses default open recovery and manual rollback.
If that transaction retained a deadman, its durable scheduler identities also
block Run, ExecutePlan, manual rollback and recovery restoration on the same
recorded host before mutation. This gate never clears because a computed fire
time passed, and a later operation does not query or clear it automatically.
The refusal lists the recorded host, each systemd timer and service, and each
at(1) job number with its marker and rollback script. After confirming on that
host that remote work stopped and every listed timer either completed its
rollback or is gone without running, clear one transaction with:

```bash
kensa recover --txn UUID --acknowledge-quiescence
```

For a terminal transaction this is metadata only: no host connection or
inverse runs. It stores an unsigned clearance timestamp, not an append-only
audit event or machine proof, and clears the retained-timer admission gate.
An agent response that says execution began, already fired or disappeared is
not a clean commit-path cancel. Admission never uses the destructive agent
cancel RPC as a status check. UUID lookup also works for older or custom
terminal records whose stored host is empty; current shipped Remediate and
Execute paths store the connected host. A supplied host must not contradict a
nonempty stored host. Then use the separate manual rollback command with the
actual target:

```bash
kensa rollback --host HOST --txn UUID
```

Manual rollback restores eligible successful steps. If a failed step remains
pending, it returns a non-success result naming those indices, leaves that step
unchanged and preserves the transaction's original terminal status. It never
calls a partially restored transaction rolled back or claims the host unchanged.

An unfinished entry still needs an actual target to restore. Its identity
checks are not waived by acknowledgment. Both acknowledgment flags must be
used together; malformed or unpaired flags fail before opening the store.
Failed recovery outcomes are reported as failed and return a nonzero exit.

Before any replay or deliberate rollback, check whether the host changed
since capture. The inherited crash-open replay can overwrite later edits;
this change does not add a content-based stale-state check. No terminal
automatic replay is introduced.

| Flag | Meaning |
|---|---|
| `--host` | Target for interrupted restoration; optional for terminal UUID clearance. |
| `--txn UUID` | Select one unknown transaction; use with acknowledgment. |
| `--acknowledge-quiescence` | Assert remote work stopped and every listed timer completed its rollback or is gone without running. |
| `--user`, `--port`, `--key` | SSH connection settings for actual restoration. |
| `--sudo` | Use sudo for host operations. |
| `--quiet` | Suppress normal output; refusals and required attention still appear. |

## `history`: query the transaction log

`kensa history` queries the log. With no filters it lists the most recent
transactions.

```bash
kensa history                                  # 50 most recent
kensa history -H rhel9-host.example.com -S 24h          # one host, last 24h
kensa history -T <txn-uuid>                    # one transaction by UUID
kensa history -a by_host -S 168h               # 7-day posture per host (168h)
kensa history --stats                          # summary counts, then exit
```

| Flag | Meaning |
|---|---|
| `-H, --host` | Filter by host ID. |
| `-R, --rule` | Filter by rule ID. |
| `-S, --since` | Since a duration or an RFC3339 time. The duration uses Go units (`s`, `m`, `h`); there is no day (`d`) unit, so write seven days as `168h`. |
| `-n, --limit` | Max rows (default 50). |
| `-T, --txn` | Fetch a single transaction by UUID. |
| `-a, --aggregate` | Aggregate key: `by_host`, `by_rule`, or `by_framework_control`. |
| `--stats` | Print summary stats (sessions, transactions, by status / severity / host) and exit. |
| `--format` | `table` (default), `json`, or `jsonl` (jsonl is transaction-list only). |
| `--prune N` | Delete eligible history older than N days, including each deleted transaction's journal/resolution metadata; keep open PREPARE data and its explicitly linked session. **Destructive**; long-only. |
| `--force` | Skip the `--prune` confirmation prompt (required in non-interactive runs). |
| `-q, --quiet` | Suppress default output. |

```bash
# Stream the last 200 to a log aggregator as JSON Lines:
kensa history -n 200 --format jsonl | jq -c .

# Prune in CI/cron without a prompt:
kensa history --prune 30 --force
```

`--prune` cascades only through deletable history; actionable recovery
records are retained, with the session header only when the open journal
explicitly links it. A legacy journal without linkage does not retain a header.
Terminal history remains prunable. Its summary labels the retained count as
`open PREPARE retained`; it is not a count of terminal metadata that was
deleted. Deleting an eligible session removes its deletable transactions,
child evidence, journal and resolution rows too. The
interactive form prompts for confirmation; add `--force` for cron and CI.

---

## `diff`: drift between two sessions

`kensa diff` compares two **stored** sessions and emits the per-rule
drift between them: status changes, rules added (in the second session
only), and rules removed (in the first only).

```bash
kensa list sessions                          # find the session IDs first
kensa diff <id1> <id2>                        # compact drift report
kensa diff <id1> <id2> --show-unchanged       # include unchanged rules
kensa diff <id1> <id2> --format json          # programmatic output
```

| Flag | Meaning |
|---|---|
| `--show-unchanged` | Also list rules whose status is identical between the two sessions. |
| `--format` | `text` (default) or `json`. |
| `-q, --quiet` | Suppress default output. |

The direction follows git's convention: `SESSION_ID_1` is the earlier
("before") snapshot and `SESSION_ID_2` is the later ("after") one;
reversing the arguments inverts the report. Comparing across hostnames is
allowed; a stderr note discloses the cross-host scope.

To populate sessions for `diff`, run `check --store` (a persisted scan)
or `remediate` (always persisted), then find the UUIDs with `kensa list
sessions`.

---

## Finding session IDs

Most of these commands key off a session UUID. List them with:

```bash
kensa list sessions                          # 20 most recent
kensa list sessions -H rhel9-host.example.com         # one hostname
kensa list sessions --format json -n 5       # last 5 as JSON
```

The `session_id` column is the UUID that `rollback --info` / `--start`
and both `diff` arguments expect.

## Next

[06 · Rule authoring](06-rule-authoring.md) covers writing your own
rules; [10 · Mechanisms](10-mechanisms.md) details the reversal level you
get from each mechanism.

### Cancellation and recovery

Cancellation stops new work. Admitted completion and recording remain owned;
each inverse gets its own bound after cancellation and no new active-caller
deadline. An unrestored or uncertain step keeps its deadman armed on a failure
path. Before remote Arm, Kensa stores an arming sentinel; before first Apply it
replaces that sentinel with exact scheduler identities. A successful inert Arm
clears the sentinel, but a crash in that reply window leaves a conservative
gate for acknowledgment. Fire time is informational only. The default timer
stays 120 seconds. Failure to confirm arm cleanup or cancellation, including
nil completion, exit below zero or exit 255, is unknown, never a clean unchanged
host.

Only unfinished no-terminal entries are automatically replayed. A terminal
unknown can be cleared by UUID, with no restoration; manual rollback is a
separate step. Every production handler still skips its failed Apply.
Read transaction Status, HostUnchanged and Error together, including cleanup
errors on committed, staged, rolled_back or recovered outcomes.

Pruning retains open PREPARE capture/journal and its explicitly linked session.
It also retains a terminal transaction, its recovery data and linked session
while a durable timer identity remains. Other terminal history and recovery
metadata are prunable atomically. This does not promise retention of a legacy
session with no journal linkage.

An interrupted entry with no terminal row and no stored host identity cannot be
restored through the CLI. Supplying `--host` does not establish where it ran.
UUID-only, connection-free clearance applies to terminal transactions only.
