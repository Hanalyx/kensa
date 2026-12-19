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
| `rolled_back` | The engine began reversing in the **same run**, and three things held: no apply step failed, every reversed step reported `Success: true` with no partial restore and its state, read back after the rollback, equals its captured pre-state, and no successful non-capturable step was left behind. Two comparisons are looser by design: a service is compared on whether it is running (a unit that was `failed` and reads back `inactive` is restored), and a `file_permissions` step that selected its files with `find` is compared over the files it captured, so a new matching file does not count, nor does a captured file deleted before the rollback ran, which the rollback lists as removed since capture. |
| `partially_applied` | The same conditions on apply and reversal held, but a `transactional: false` rule ran at least one non-capturable step that succeeded and cannot be reversed. Those steps keep their per-step `Stranded` flags, which say which ones. |
| `errored` | A phase could not complete within the deadline, or a terminal step (signing or persistence) failed. `HostUnchanged` distinguishes an abort that never mutated the host. A capture whose prior state no rollback can restore also ends here, before any change: for example, a service unit that is `indirect`, `generated` or `enabled-runtime` at boot, or `activating` or `reloading` at the time. Run again once the unit has settled, or change it by hand. |
| `rollback_failed` | The host is in an unconfirmed state, for either of two reasons. **An apply step failed.** The engine does not reverse a step whose own apply failed, and it cannot know what that step changed before failing, so its effects are unresolved; earlier successful capturable steps are still reversed. **Or a reversed step reported failure or a partial restore, or its state read back after the rollback differs from its captured pre-state or could not be read back.** Such a step stays pending, and its rollback result is a failure that says the step is not restored. In the run's own rollback and in a recovery replay, the result also carries `[post-state: DIVERGES from pre-state]` or `[post-state: unobserved]`. Either reason wins over `partially_applied`, and any successful non-capturable step keeps its `Stranded` flag. |
| `refused` | The first step's handler declined before changing anything (for example, an audit rule would duplicate one already on disk, a package removal could not be undone because another installed package depends on it or its installed version is not in the configured repositories, the boot guard cannot arm on the host, or, in agent mode, a rewrite would lose a file's hard links or extended attributes). For a step whose state Kensa captures, the engine read the state back and found it equal to the captured pre-state. For a step it cannot capture (the grub mechanisms), the status rests on the handler refusing before any change. Nothing was applied, so nothing was rolled back. `HostUnchanged` is true, the step's `Detail` gives the reason, and the signed envelope records `refused`. A refusal at a later step, after earlier steps applied, is `rollback_failed`. `kensa rollback` refuses a refused transaction before any change, because there is nothing to roll back. |
| `recovered` | An interrupted transaction (the process died after pre-state was persisted but before any terminal record) was reversed out-of-band by [`kensa recover`](#recover-crash-recovery). |

The key distinction: **`rolled_back`** is the engine undoing a failure
*within the same remediate run*; **`kensa rollback`** is you reversing a
*committed* transaction later; **`recovered`** is `kensa recover`
cleaning up a *crash*.

`HostUnchanged` does not count Kensa's instance marker, which a
transaction can create (see [Target identity](#target-identity)).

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
| `--accept-target TOKEN` | With `--txn` only: accept one target-identity refusal, by the token it printed. |
| `--accept-kept-outputs=UUID` | With `--txn UUID` only, the same id, and `KENSA_NO_AGENT=1`: roll the transaction back again and, if that ends with only the audit outputs kept, record it as final. See below. |

`--start` reverses a whole **session** and is the primary path, including for
a `kensa remediate` you ran on the CLI, which records a session you can find
with `kensa list sessions`. The binary's help labels `--txn` as *legacy*: it
reverses a single transaction by UUID (from `kensa history`), a fallback for
undoing one transaction rather than the whole session. Both connect to the host,
so they take the
same target flags as `check`/`remediate`: `-H/--host` (required here),
`-u/--user`, `-k/--key`, `-P/--port`, `--sudo`, `--sudo-password`
(and `KENSA_SUDO_PASSWORD`), `--strict-host-keys`/`--no-strict-host-keys`.

`--start` undoes the session's transactions newest first, so two rules in
one session that changed the same file end at the file's original bytes. A
rollback of an older change is refused, with nothing changed, when a newer
change recorded under the same host name holds a change Kensa can restore
(see the `--txn` refusals below). This covers two sessions, and `--start`
and `--txn`, recorded under the same host name. The same host reached under
another name is matched only when both transactions recorded the same
HostUUID, which a library caller sets (`HostConfig.HostUUID`), or when a
library rollback's own `HostConfig` gives the HostUUID or host name the newer
transaction recorded; then a newer transaction refuses whatever host name it
recorded. The check reads the
store once, before the first step: a remediation started on the same host
while the rollback runs is not seen.

`--start` stops at the first rollback that fails, leaves every older
transaction in place, lists those as not attempted, and exits non-zero; run
it again once the cause is fixed. A partial rollback also stops it, except
one of `audit_rule_set`, `sysctl_set`, `mount_option_set` or
`kernel_module_disable` that reports the files the change wrote restored, with
no step failed, on a transaction whose record has nothing pending or
unresolved, and whose outcome was recorded: these leave
only the running state, and files rebuilt from them at boot. On the direct
SSH rollback path (no agent), an `audit_rule_set` rollback that left
`/etc/audit/audit.rules` or `/etc/audit/audit.rules.prev` other than as
captured, for example after another reload of the audit rules since the
change, does not report that, and it stops `--start` like any other partial.
Through the agent, a rollback over audit netlink does not check those two
files, and `/etc/audit/audit.rules` may still hold the rolled-back rule until
it is rebuilt from the restored rules at the next boot or reload. Where audit
netlink is unavailable, the agent rolls back over the shell and checks them,
but a partial from there stops `--start` and offers no way to accept it. An agent from an
earlier release reports no partial that way. Kensa does not reconcile those: follow the remedy
the warning names. A reboot covers only part of it. It reloads the restored
files, which is not always the value captured before the change: a value set
by hand at runtime is not set again, and a module loaded by hand is not loaded
again.
`--start` counts such a rollback as partial, goes on to the older ones,
prints the next step, and exits non-zero. The transaction keeps its status.
No later rollback restores its files again, since older transactions may have been rolled back
underneath it: a later `--start` lists it as restored by an earlier rollback,
and `--txn` of it is refused. A session that holds a transaction recorded
before this release's start order, and whose order cannot be established, is
refused before anything changes; the output says what the order was taken
from. A session recorded before this release whose transactions all kept a
start order is ordered by it, and a refusal by the newer-transaction check can
still come after `--start` has rolled back part of it.

### Accepting kept audit outputs

On the direct SSH rollback path only (`KENSA_NO_AGENT=1`), an
`audit_rule_set` rollback can restore the rule's drop-in and still leave
`/etc/audit/audit.rules` or `/etc/audit/audit.rules.prev` other than as
captured. It counts them as kept when, after it finished, they differ in any
way from what was captured: their content (another reload of the audit rules
since the change, or the rollback's own reload), a file absent, or its mode,
owner or SELinux label. For a transaction remediated by a release that did not
record those files, it counts them as kept whenever it can read them. Rolling
it back again usually ends the same way, so on its own it would hold every
older rollback on the host back. When those two files are the only state on
disk the rollback left, and its record is clear, the partial names each file
as it is, with its full sha256, and the command that accepts it:

```bash
KENSA_NO_AGENT=1 kensa rollback --txn UUID --host HOST --accept-kept-outputs=UUID
```

Add your usual connection flags. The command rolls the transaction back
again. If that rerun again ends with only the two files kept, it records the
rerun's outcome as final, naming the files as the rerun left them, which may
differ from the ones the earlier partial named: read them in the output
before relying on them. The transaction keeps its status, older rollbacks on
the host go on, and the transaction is not rolled back again. If the rerun
instead restores the files and leaves only running state, that outcome is
recorded as final, as it would be without the flag, and nothing is accepted.
If it ends any other way, nothing is recorded as final. The command prints
which of these happened, and exits 0 only when the acceptance was recorded or
the rerun restored everything. `--info`, `--list --detail` and
`kensa history` label an accepted transaction "rolled back except audit
outputs kept, accepted with --accept-kept-outputs", with the files and their
sha256; `--start` lists it by rule and transaction; the JSON output does not
label it. The flag is refused before any change without `--txn`, with
`--start`, without `KENSA_NO_AGENT=1`, for an id other than the one given to
`--txn`, for more than one id, together with `--accept-unrestorable`, and when
no rollback of the transaction ended with only those files kept. Until such a
partial is accepted, a rollback of that transaction in agent mode (`--txn`, or
`--start` reaching it) is refused before any change and names the direct SSH
command: the agent's rollback over audit netlink does not check those files,
so it would record them as restored. If a target-identity refusal interrupts an
acceptance, the command it prints keeps `--accept-kept-outputs`. A program
using Kensa as a library cannot accept the files.

### Clearing what a package's scripts left

Removing a package doesn't undo what its install scripts did. A script can
add a user or group, add an existing group's member, or create files the
package doesn't own. When a package step's rollback removes what the install
added, it also reads the account files (`/etc/passwd`, `group`, `shadow`,
`gshadow`, `subuid` and `subgid`) and compares them with the capture. It
also checks whether any path those packages owned is still on disk with no
package owning it, and whether the removal saved an edited configuration
file (`.rpmsave`, `.rpmnew` or `.rpmorig`; `.dpkg-old`, `.dpkg-dist`,
`.dpkg-new`, `.dpkg-bak`, or a `.ucf-` copy). Kensa records account and group
names as they are. It records the other passwd and group fields only as
hashes, but anyone can guess those for fields that are world-readable.
It records subordinate ID ranges as they are, and never reads a password
hash. A package removal checks the accounts after it installs the package
again.

If anything is left, the step's rollback fails, so the transaction ends
`rollback_failed` with the host changed, and `kensa remediate` exits 1. The
rollback lists the users, groups and memberships added or changed since the
remediation. The package's scripts may or may not have made them: another
program or an administrator may have. Check each one before you run
anything. For each one the install added, the rollback then gives the
commands that remove it, in this order:

1. `gpasswd -d USER GROUP` for a member added to a group that existed before.
2. `usermod --del-subuids` or `--del-subgids` for a subordinate ID range
   added to a user that existed before.
3. `userdel USER` for an added user.
4. `groupdel GROUP` for an added group, when it still exists.

It names each path left, which may have existed before the install, and
gives `rmdir DIR` for each directory, deepest first. Use it only for a
directory the install created, and first remove what the install added
inside it, since the rollback names the contents but doesn't remove them.
It names each saved configuration file, which holds changes made after the
install: keep what you need, then remove it. It names an entry that was
removed or changed, and a file left, for you to restore or remove by hand.
Then it gives the rollback command for the host and the transaction:

```bash
kensa rollback --host HOST --txn UUID
```

Add your usual connection flags. Run the commands you've checked as root on
the host, then run the rollback. With the residue gone, it finds nothing
left to remove and ends `rolled_back`. To check the paths again, the rerun
lists the packages' files from their archives (`dnf repoquery`, or
`apt-get download`), so it needs the repositories the install used. If a
repository no longer offers the exact build, or the listing names no file,
the rollback fails and says why. Kensa never runs the clearing commands
itself.

Output: `--format text` (default) or `json`; `-q/--quiet` suppresses it.

Both modes check, before any inverse runs, that the host is the machine the
transaction changed (see [Target identity](#target-identity)). A
matching host name is not enough. `--start` checks every transaction of the
session first and refuses the whole session, with nothing changed, if any
one fails. It accepts no token. When every refusal offers a token, it prints
`kensa rollback --txn` commands newest first, each refused one with its
token. On a machine with Kensa's instance marker, or with
`KENSA_NO_AGENT=1`, it lists one command per transaction; once you have
confirmed the machine, run them one at a time, in that order. In agent
mode on a machine without the marker it prints only the newest
transaction's command, then the `kensa rollback --start` command to run
after it. That first command can write the marker, which changes the
other tokens, so the second listing prints them again; a machine that
cannot hold the marker keeps them. In agent mode on a
machine that answers the identity read without an identity, it lists no
command, because the agent cannot be bound to that machine; it names
`KENSA_NO_AGENT=1` and what direct SSH does not give. When any refusal
offers no token, it lists none, and the session cannot be rolled back on
that machine.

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

It never replays a terminal outcome, with one exception: a recovery that
did not finish. When the connection is lost while recovery is restoring a
transaction, the outcome recovery records (rollback_failed, or errored if
its evidence could not be signed) keeps the unrestored steps pending, and
recovery prints which steps were restored and which restorations may or
may not have run. A later `recover` resumes that transaction and restores
only its pending steps.

While recovery restores a transaction, new work on the host is refused.
Before its first restoring command, recovery records that transaction's
restoration gate and marks the restoration's completion unknown. The gate
is a record of its own kind with no timer behind it: recovery releases it
without any command to the host, and refusals name it as "the restoration
gate". Only the outcome with nothing left pending removes the gate:

- A recovery killed while restoring leaves the gate and the unknown mark.
  Only the acknowledgment resumes it.
- A restoration that fails cleanly keeps the gate with its outcome known.
  A plain `recover` resumes it.
- A restoration that fails with a definite error keeps its journal entry
  while a step is pending. Any other terminal outcome, including a
rollback_failed or partially_applied run, stays an operator decision
through `kensa rollback --txn`, which records no restoration gate of its
own.

A step whose restoration fails every time keeps the host gated, and each
plain `recover` tries it again and fails the same way. `recover` prints
the cause on stderr, as
`  transaction <id>: step N (mechanism) was not restored: cause`. A step
whose restoration ran but whose completion was lost with the connection is
not printed this way, because whether it restored is not known: the text
after a lost connection names it as a step whose restoration may or may
not have run, and the acknowledgment resumes it. Fix
it on the host (for example a full disk,
a read-only mount or a changed permission), then run a plain `recover`:
it resumes the pending step, and the gate is removed once nothing is left
pending. A step that can never be restored keeps the host gated; this
release has no command that clears the gate without restoring the step.

### One unfinished transaction per host

A host holds at most one unfinished transaction, apart from the gate
clearance described at the end of this section. New work is admitted on a
host only while no other transaction there is unfinished:

- one with no recorded outcome: still running, or interrupted;
- one whose record still lists a step to restore, whatever its status;
- one whose completion is unknown;
- one that holds recorded timers or a restoration gate.

A committed, staged, partially applied, rolled-back or recovered
transaction with nothing left on its record, a failed one with nothing
left on its record, and a scan do not hold the host. A record Kensa cannot
read is never taken as an answer: the command is refused with nothing
changed. If the read failed, run the command again (when the check of a
run's own pending steps could not read its records, the refusal still names
that run's rollback, which checks again). If a refusal by `remediate`,
`recover` or `rollback --txn` comes from a stored value that cannot be
decoded or converted, as in an edited store, the refusal is permanent and
says to restore the host by hand (below). A recovery refused for a newer
entry or for retained deadman work still also prints its advice to run
recovery again; follow the by-hand route. Read-only commands such as
`kensa history` print the store's error alone. A transaction's started and
finished times wherever its record is read or listed, a listed
transaction's id, a journal entry's creation time and the history
statistics' earliest and latest times are still read as zero when they do
not parse. `kensa migrate` refuses as undecodable a start or finish time
that does not parse when it is a host's earliest start or latest finish
among its transactions that have no session. A store file whose pages are damaged is reported as the
database's own error. The check and the new transaction's first durable write are
one step under the store's write lock, so two `kensa` processes sharing a
store are never both admitted. `remediate` also checks before it
captures anything, so a refused rule sends no capture or change command to
the host; its read-only probes and its check still run. A rule that passes
that read and then loses to another `kensa` process is refused when it
records its capture, after the capture's reads and before any change.

The refusal names the unfinished transaction and the command that
finishes it:

- an interrupted transaction, or a recovery that did not finish: a plain
  `kensa recover --host HOST`. While a `kensa` process is still running
  that transaction, `recover` refuses and changes nothing; run it once that
  process has ended;
- a completion that is unknown: the acknowledgment, `kensa recover --host
  HOST --txn UUID --acknowledge-quiescence`, after the host checks it
  names; the next refusal then names anything still to restore;
- a run whose own rollback left a step to restore, which recovery does
  not resume: `kensa rollback --host HOST --txn UUID`.

Run the command it names, then run the new work again. After an
interruption, or a run or recovery whose own rollback left a step to
restore, nothing new runs on that host until that transaction is
finished.

The rule holds per host name. Another name or address for the same
machine is not matched, and a transaction a library caller records with no
host name is not seen by work on a named host; `kensa recover --host`
cannot name it. A gate clearance is the one exception: it admits new work
beside the transaction on one replacement machine (see
[Target identity](#target-identity)).

Interrupted transactions are still restored newest first, by the order in
which they were prepared. This rule keeps a host name to one unfinished
transaction, except beside a gate clearance, which admits new work on a
replacement machine while the cleared transaction stays unfinished. The
order matters there, and for a store written without this rule (an
unreleased development build of this change) or one edited by hand. There:

- an older interrupted transaction beside a newer run with a step to
  restore is refused. When a gate clearance admitted the newer run on a
  replacement machine, roll the newer run back there with
  `kensa rollback --txn`, which the clearance admits, and then recover the
  older one. In a store written without this rule Kensa restores neither;
  restore the host by hand to its state before both;
- an older interrupted transaction beside a newer committed change to the
  same target is restored under that change: recovery writes the older
  pre-state back, and the newer transaction stays recorded as committed.
  Check the host's later changes before you recover such a store.

`kensa rollback --txn` is refused, before anything changes, by:

- another unfinished transaction on the host: the refusal names it and the
  command that finishes it;
- the idle gate of the transaction you roll back, when it has a recorded
  outcome: the refusal names the plain `kensa recover` that finishes its
  restoration, and the rollback is not needed;
- a running gate, or recorded timers;
- a newer transaction recorded under the same host name, or under any name
  with the same recorded HostUUID, that still holds a change Kensa can
  restore: a step that applied and that neither its run's
  rollback nor a manual rollback restored. A step that failed to apply does
  not count here; the next item covers it. The refusal names the transactions and the `kensa rollback --txn`
  commands that undo them. When the order of each is known they are listed
  newest first; run them in that order. Once each
  rollback succeeds, or ends with its files restored and running state not
  reconciled, this rollback is no longer refused for it; if that rollback fails,
  this one stays refused until the newer one is restored. When Kensa cannot tell
  which of two transactions recorded before this release came last, it
  undoes neither; check the host by hand. The same refusal applies to
  `--start`.
- a newer transaction recorded under the same host name, or under any name
  with the same recorded HostUUID, or one Kensa cannot order against this
  one, that may hold a change no rollback restores and that
  the rollback may write over:
  - a `command_exec`, `grub_parameter_set`, `grub_parameter_remove` or
    `crypto_policy_subpolicy` step, even one recorded as failed, since it may
    have changed the host before it failed. In a transaction that records no
    step, such as one `kensa recover` finished after the run was cut off, the
    step counts from its saved marker; this also counts one that stopped
    before its first step, though that step never ran;
  - a capturable step recorded as failed that no rollback restored, since its
    handler may have written before it failed. It counts when a path its saved
    state names, or `/etc/fstab` for `mount_option_set` (and the policy and
    PAM files for `crypto_policy_set` and `authselect_feature_enable`), is,
    contains or lies under a path the older change's saved state names; or
    when both name the same SELinux boolean, mount, kernel module (`-` and `_`
    the same) or sysctl key (`/` and `.` the same, spaces trimmed). Writing IPv4
    forwarding makes the kernel rewrite `net.ipv4.conf.all.accept_redirects`,
    `conf.default.forwarding` and each device's forwarding, as read from the
    kernel code, so `net.ipv4.ip_forward` and the `net.ipv4.conf.*.forwarding`
    keys are one key, and the `net.ipv4.conf.*.accept_redirects` keys are
    grouped with them (the others to fail closed); the
    `net.ipv6.conf.*.forwarding` keys are one key. Two `config_set` steps count
    only on the same key line, and two `mount_option_set` steps only on the same mount. A
    mount point is not a path these compare. These are the paths compared, not
    every path a mechanism writes. How one package, systemd unit or audit rule
    changes another is not known here, so a failed package step holds every
    older package rollback on the host, a failed unit step every older unit
    rollback, and a failed `audit_rule_set` step every older `audit_rule_set`
    rollback.

  A `manual` step and the checks `kensa check --store` records run nothing on
  the host and do not count. No rollback undoes these changes, so rolling the
  newer transaction back first does not help. The refusal names each such
  transaction, its rule and mechanisms, and the command to run instead: the
  same rollback with `--accept-unrestorable=<id>[,<id>]`, naming exactly those
  transactions, and with `--db` when the transaction log is not the default
  one. That rollback restores the older change and is reported partial,
  naming them; it is never reported as a success. A set that names any other
  transaction, or one given when none is needed, is refused before anything
  changes. A `command_exec` step may change anything on the host, so a single
  newer one makes every older rollback on that host need the flag. A
  `grub_parameter_set` or `grub_parameter_remove` step counts only against a
  change whose saved state names a path under `/etc/default/grub`,
  `/etc/kernel` or `/boot`, or starting with `/etc/grub2`. These are the
  paths compared, not every path a grub step writes. A
  `crypto_policy_subpolicy` step counts only against `crypto_policy_set` or a
  path under `/etc/crypto-policies`. With `--start`, a member of the session
  that `--start` rolls back (committed or staged) counts against the members
  older than it as a transaction outside the session does. Any other member
  counts the same way when it is newer than the oldest member `--start` rolls
  back, or cannot be ordered against it, and then against all of them; one
  older than all of them is named instead (below). The set may name them. So
  `--start` over a
  session in which a `command_exec`, grub or crypto subpolicy step, or a
  step recorded as failed, ran after another change it may reach now refuses
  until you accept it with `--accept-unrestorable`. The set is checked against the
  whole session before anything changes, and an accepted rollback is listed
  as partial and accepted while `--start` goes on to the older transactions.
  The text output of `kensa history`, `kensa rollback --info` and `kensa
  rollback --list --detail` marks a transaction rolled back this way, whatever
  status it kept, and `kensa history` names the newer transactions. Check the
  host with `kensa check` afterwards, and remediate again where the newer
  change is still needed.

No rollback restores a `command_exec`, `grub_parameter_set`,
`grub_parameter_remove` or `crypto_policy_subpolicy` step. When a transaction
has one, is not rolled back or recovered (those are refused as already
restored when their safety record is clear), its safety record is clear and
no other step fails or is partial, its rollback restores the transaction's
other steps and is reported partial, not a success, naming each such step:
"step N (command_exec) was not restored: no rollback restores it". The
transaction keeps its status, and the step goes on counting against older
rollbacks on the host. Rolled back again, such a transaction is partial again
and says its other steps were restored earlier. When that outcome cannot be
recorded, the rollback says so, and a later rollback restores the other steps
again. Otherwise the rollback is reported as the other step or the safety
record gives.

`--start` counts such a member partial, exits non-zero, prints a `not
restored:` line for it, and goes on to the older members; in its JSON output
the member has `success` false, `partial` true and the detail in `warning`.
When the outcome cannot be recorded, `--start` prints no `not restored:` line
for it, stops there, and lists the older members as not attempted.

`--start` also names each member it does not roll back (one that is not
committed or staged, or whose files an earlier rollback restored) that may
have changed the host and is not known to be restored. It states only what
the member's record shows: a step no rollback restores; a step recorded as
failed, which may have written; an applied step no rollback restored; a run left unfinished
on the host, with the command that finishes it; or a `rollback_failed`
status. It counts the member in `partial` but not in `attempted` (in JSON, a
`per_txn` entry with `rule_id`, `success` false, `partial` true and
`warning`), exits non-zero, keeps the member's status, and names it again on
every later `--start`. While such a member's run is unfinished on the host
(a failed step that armed the deadman timer can leave it so), the members
`--start` rolls back are refused until that run is finished. An `errored` member with no step recorded is named
only while its run is unfinished on the host, with the command that finishes
it, and not when its run is finished.

The text output of `kensa history`, `kensa rollback --info` and
`kensa rollback --list --detail` names the steps a rollback left in place, and
`kensa history --stats` counts such a transaction as committed. Check the host
with `kensa check`, and remediate again where the change is still needed.

A step already restored is not restored again: its pre-state was written
back, and older transactions may have been rolled back since. A rollback skips
the steps that the run's own rollback, or an earlier manual rollback, restored
whole, and is refused before any step is undone when none is left. A
transaction rolled back or recovered is refused the same way when nothing is
pending, unrestorable or unresolved on its record; a record that is not clear
goes on. In agent mode the agent is started before this refusal. Check the
host with `kensa check`, and remediate it again if it needs the change.

A transaction still waiting in recovery, with no recorded outcome yet, is
not found by `kensa rollback --txn` at all; `kensa recover` restores it.

When the transaction you roll back is a run whose own rollback left steps
to restore, the rollback also restores the steps left pending, whether
its deadman covered them or their completion was lost and then
acknowledged, including a step whose apply failed. Each pending step is
checked first with the identity check recovery uses, against the steps the
run recorded and the journal's intent: the intent is the step the run
recorded (the journal's intent step where the run recorded none); the
journal's step must name the recorded step's mechanism, and the recorded
capturable flag must match that mechanism's handler. It is restored from its captured pre-state with the
mechanism's own rollback, as the deadman or recovery would have. The
run's other applied steps are rolled back as in any manual rollback,
without that check. If a read the check needs fails, the rollback is
refused with nothing changed; run it again. If a stored value it needs
cannot be decoded or converted, the refusal is permanent: restore by hand
(below).
The write is the same whether or not the deadman already ran. While the
transaction's journal entry is kept, each step the rollback reports
restored is read back: when its state differs from its captured pre-state,
or cannot be read back (including when the journal entry itself cannot be
read), the rollback fails, names the step, and the transaction keeps its
status. A lost
completion is refused until you acknowledge it. When every step the run
recorded is restored, the transaction becomes `rolled_back` and the host
is free for new work. A pending step Kensa cannot restore refuses the
rollback before any change, and the refusal of new work says so.

When a pending step cannot be restored by Kensa, restore it by hand.
`kensa history --txn UUID` prints the transaction's record, including the
captured pre-state of each step. No command in this release clears that
transaction's record, and editing the store by hand is not supported, so
after you restore the host, this store keeps refusing new work on that
host. Other hosts in the store are not affected. If the transaction
recorded a deadman or restoration-gate timer (a systemd timer or an at
job), it may still be armed on the host and write the captured pre-states
when it fires; check the host for it before you restore by hand.

When a refusal says a stored record cannot be decoded, it names the
transaction when only that transaction's record was read. A refusal from a
check of every transaction on the host names none, even when the value is
in the rollback's own safety record or journal entry. `kensa history`
lists the host's transactions that have a recorded outcome, if their
records can be read. An interrupted transaction has no outcome there, so it is not listed, and no
command in this release lists interrupted transactions without acting on
them; the refusal of new work on the host names the one it finds. `kensa
history --txn` prints the record of a transaction with a recorded outcome,
including one that still holds its host, but not an interrupted one, and it may not print a record that cannot be decoded. It
does print one whose only undecodable value is in its safety record or
its journal entry. Otherwise, restore the host from what you know of the
change that transaction made.

A manual rollback records nothing durable while it runs, and it does not
hold the host: new work started in another `kensa` process while it runs,
or between its check and its first restore, is admitted. Do not start new
work on a host you are rolling back. A committed transaction whose
rollback fails partway stays committed. Such a host is
not refused for new work, so after a failed manual rollback, rerun it, or
restore the host by hand, before you run new work there.

### Transactions left by older releases

Releases up to v0.13.0 record no timers for an interrupted transaction, so
recovery cannot cancel them: they stay armed after recovery and can still
fire later and revert the host, including new work done since. Before
upgrading, recover interrupted transactions with the old binary, or let
their timers fire first. If the store still holds an interrupted transaction,
Kensa refuses the upgrade and leaves the store contents unchanged. The error
reports the total number of interrupted transactions, lists up to five
transaction IDs with their hosts and gives the count of any others.
Run the earlier release's `kensa recover` against each affected host, then
open the store with this release. (When the store holds a WAL that was
never checkpointed, closing it folds that WAL into the main file. The file's
bytes change while its contents stay the same.)

That refusal covers the whole store: one such transaction on one host
refuses every command against the store, for every host, until it is
finished. Two cases have no route through the earlier release:

- its `recover` must reach the host, so a transaction interrupted on a
  host that no longer exists or cannot be reached cannot be finished.
  Start a new store, and keep the old one for its history;
- its `recover` does not check for later changes: it restores an
  interrupted transaction's pre-state even under a later committed change
  to the same target. Check the host's later changes before you run it.

A rollback_failed or errored transaction recorded by an older release has
no record of what is left to restore, so after the upgrade it does not
refuse new work on its host. Roll it back with the old binary, or check
the host, before upgrading.

### Retained deadman work

Detected unknown quiescence refuses default recovery and manual rollback.
If a transaction retained a deadman, its recorded timers also block new
work on the host before any mutation: Run, ExecutePlan, Remediate, Execute,
manual rollback and recovery restoration. The gate is checked under the
host name the caller gave or the record stores, and, on the bundled SSH
transport, under the name that transport dials. Another name or address for
the same machine is not matched. The gate uses the machine's identity only
to apply a gate clearance (see [Target identity](#target-identity)). An empty host name is checked against every host's records.

`kensa remediate` prints each refused rule to stderr and exits `1`. The
refusal lists the recorded host, each systemd timer and service, each at(1)
job number with its marker and rollback script, and, for a timer held by
the kensa agent process, that process. The gate never clears because a
computed fire time passed.

When a transaction's own recorded timers are the only thing keeping it
from recovery, `kensa recover --host HOST` cancels them on the host first
and restores the transaction only when the host confirms that every one is
gone. On a host where the deadman never ran, with no
`/var/lib/kensa/deadman`, no rollback has fired when the nearest directory
that exists above it is a real directory the session can search; a symlink
or a directory it cannot search keeps the timers. When another
transaction comes first, the transaction's gate replaces the timers it
confirmed canceled and keeps new work refused while it waits its turn. A timer the host does not confirm gone stays recorded, the
transaction is refused, and the gate stays. A timer held by the kensa agent
process cannot be canceled this way and always keeps the transaction
refused.

### Acknowledging a transaction

After confirming on the host that remote work stopped and every listed
timer either completed its rollback or is gone without running, clear one
transaction with the same connection flags you use for `remediate`
(`--user`, `--key`, `--sudo` and so on):

```bash
kensa recover --host HOST --txn UUID --acknowledge-quiescence
```

When the transaction has recorded timers, the acknowledgment first cancels
them on the host and is refused unless the host confirms each one gone;
the refusal says so, and the gate stays. Only a root session's answers
count: over a connection whose `id -u` is not 0, nothing is confirmed gone
and the refusal says to rerun with `--sudo`. An at(1) timer is found by
the marker its queued job carries, never by its job number alone, since
at(1) reuses numbers; a job without the marker is never removed. Timers
held by the kensa agent process cannot be canceled. In agent mode, a run
that arms them first reads the target's boot id
(`/proc/sys/kernel/random/boot_id`) and records it with them; when the
boot id cannot be read, nothing is armed and no change is applied. While the arm is in progress, the record it keeps carries the boot id too
and is held the same way. The acknowledgment releases those timers only
when the target now reports a different boot id: they can no longer fire,
but the agent may have run the inverses before the boot id changed (a
reboot's shutdown included), so the release itself records no restoration. A finished
transaction keeps its status; an interrupted entry then resumes its
recovery, which records its own outcome. The boot id is compared on the
machine the identity check accepted. A reboot changes it, but a
different boot id is not proof of a reboot: a clone of the machine made after it was marked passes
that check and always reports another boot id. A container that shares its host's kernel reports
the host's boot id, so restarting it does not change the boot id: for
such a container target, reboot the container's physical host. The reason is recorded and named in a note under the
`kensa history` text listing; `history --txn` and the JSON, jsonl and csv
formats do not carry it. With the same boot id, or one that cannot be
read, the acknowledgment is refused: reboot the host, then acknowledge
again. Timers recorded without a boot id are refused: restore the host by
hand to its state before the transaction. `kensa history --txn` shows the
captured pre-states of a transaction with a recorded outcome; no command in
this release shows those of an interrupted entry. No command in this
release clears that record, so the store keeps refusing new work on the
host.
If a timer's rollback already ran, recovery reports that it fired, not
that it was canceled. Whether that rollback restored the host is not
recorded. After a confirmed cancel, recovery leaves the timer's rollback
script and any fired marker in `/var/lib/kensa/deadman` on the host; the
marker is the only record there that a rollback ran.

A timer reads as gone on any machine that has no such timer. So before it
cancels any timer, recovery checks that the connection reached the machine
the transaction changed (see [Target identity](#target-identity)).

Recorded timers need the host reachable. When it cannot be reached,
nothing is acknowledged and the gate stays. There is no way to clear the
record of a host that can no longer be reached. The gate then keeps
refusing new work under that host's name, whether you name it or the SSH
transport dials it, and any new work whose host name is empty, which is
checked against every host's records.

What happens next depends on the transaction:

- **An unfinished transaction:** recovery restores it from captured
  pre-state, which can overwrite changes made on the host since.
- **A recovery that did not finish:** recovery restores its pending steps.

  For either of these, the acknowledgment is recorded even when the
  restoration cannot run yet, because a newer transaction on the host comes
  first or another transaction's retained work refuses it. The
  transaction's gate replaces its canceled timers and keeps new work
  refused, and the refusal names what comes first. Once that is resolved, a
  plain `recover` restores it; no second acknowledgment is needed.
- **Any other terminal transaction:** the acknowledgment records an
  unsigned clearance timestamp, not an audit event or machine proof, and
  no inverse runs. A transaction with no recorded timers is cleared
  without connecting, by UUID alone, even when its stored host is empty.
  Then use the separate manual rollback command with the actual target:

  ```bash
  kensa rollback --host HOST --txn UUID
  ```

  Manual rollback restores eligible successful steps and, for a run's own
  outcome, the steps still pending, as described in
  [One unfinished transaction per host](#one-unfinished-transaction-per-host).
  If a step is left, it returns a non-success result naming what is left
  and preserves the transaction's original terminal status. It never calls
  a partially restored transaction rolled back or claims the host
  unchanged.

Acknowledgment does not waive recovery's identity checks. An unfinished
transaction with no stored host is refused: a supplied host cannot
establish which machine it changed. A supplied host must not contradict a
nonempty stored host. `--txn` needs `--acknowledge-quiescence`,
`--accept-target`, or both, and each of those needs `--txn`. Malformed or
unpaired flags, and an empty token, fail before opening the store.
`--txn` with only `--accept-target` does not act on a finished
transaction that has no restoration to resume: it names `kensa rollback
--txn`, which takes the token. Failed recovery outcomes are reported as
failed and return a nonzero exit.

An embedding program has no library call for this acknowledgment; clear a
transaction by running `kensa --db STORE recover ...` against the same
store.

Before any replay or deliberate rollback, check whether the host changed
since capture. Recovery restores the state captured before the change and
does not check whether the host changed since.

| Flag | Meaning |
|---|---|
| `--host` | Target for restoration; optional for clearing a terminal transaction with no recorded timers and nothing pending. |
| `--txn UUID` | Act on one transaction; needs `--acknowledge-quiescence`, `--accept-target`, or both. |
| `--acknowledge-quiescence` | Assert remote work stopped and every listed timer completed its rollback or is gone without running; recorded timers are canceled on the host first, and timers held by the kensa agent process are released only when the target reports a boot id other than the one recorded at their arm (see [Acknowledging a transaction](#acknowledging-a-transaction)). On a replacement machine it can record a gate clearance instead (see [Target identity](#target-identity)). |
| `--accept-target TOKEN` | With `--txn`: accept one target-identity refusal, by the token it printed. |
| `--user`, `--port`, `--key` | SSH connection settings for actual restoration. |
| `--sudo` | Use sudo for host operations. |
| `--quiet` | Suppress normal output; refusals and required attention still appear. |

### Target identity

A host name can reach a different machine: another port, NAT, or a name
that was reassigned. Recovery and rollback write a transaction's captured
pre-state back to the host, so Kensa checks that the host is the machine
the transaction changed before it writes anything.

**What is recorded.** Before a transaction's journal entry is written,
Kensa reads three values over the transaction's own connection and
records them with the entry:

- the instance marker, a UUID Kensa writes once to
  `/var/lib/kensa/instance-id`;
- the machine-id, from `/etc/machine-id` or `/var/lib/dbus/machine-id`;
- a SHA-256 digest of the SSH host public keys,
  `/etc/ssh/ssh_host_*_key.pub`.

Images and clones carry the same machine-id and host keys, so those two
alone do not identify a machine. The marker does. Kensa creates it the
first time a transaction reaches the host, and never rewrites it. A
missing `/var/lib/kensa` is created with mode 0755 and the marker with
mode 0644. No rollback, recovery or deadman removes the marker. The read
happens after the first check for other unfinished work. A first
transaction that passes that check and is then refused, because another
`kensa` process opened a transaction on the host in the meantime, can
leave the marker behind; its refusal says so. When the connection fails
during the read (a transport error, no result, a negative exit or exit
255), the transaction ends `errored` before any change, and the marker
may exist. A host cannot keep a marker when, for example,
`/var/lib/kensa` cannot be created, or the marker there does not hold a
valid instance id; Kensa never replaces it. Agent-mode `kensa remediate`
refuses such a host before the agent starts, because it binds the agent
by the marker. With `KENSA_NO_AGENT=1`, on such a host or when the
host's answer is cut off before its end line, the transaction runs and
records no identity, and nothing is printed. A transaction that recorded
no identity needs a token for its recovery and rollback, and the clone
limit below applies to it.

**When commands refuse.** `kensa recover`, `kensa rollback --txn` and
`kensa rollback --start` read the identity again before they restore
anything, and the read writes nothing. Recovery also reads it before it
cancels a recorded timer. The one write before a restore is the marker
that an accepted token gives a machine without one (see below). A refusal names the recorded and the observed
identity:

| Class | Cause | Override |
|---|---|---|
| `target_mismatch` | The marker is missing or different, or the machine-id differs. | None. |
| `target_mismatch` | Only the host keys differ, as after a key rotation. | Token. |
| `target_unverified` | The transaction recorded no identity: one recorded by an earlier release, or one run on a host that could not keep the marker. | Token. |
| `target_unverified` | A recorded machine-id or host-key digest cannot be read now. | Token. |
| `target_unverified` | The marker exists but this account cannot read it, or this account cannot search its directory. | None; run again with `--sudo`. |
| `target_unverified` | The host answered without an identity, or its answer was cut off, though one was recorded. | None. |
| `target_probe_unknown` | The connection failed during the read. | None; run again. |

A refused transaction is left as it was: no inverse runs, no timer is
canceled, nothing is recorded, and an interrupted entry stays open. The
exceptions are the gate clearance below, and the marker an accepted token
wrote before a later refusal. `kensa recover --host`
refuses only the affected entry, recovers the others and exits nonzero.
`kensa rollback --start` refuses the whole session (see
[Executing a rollback](#executing-a-rollback-host-required)).

**Accepting a token.** A refusal that offers a token prints the exact
command that accepts it: `kensa recover --txn` or `kensa rollback --txn`
with `--accept-target TOKEN`. The command repeats the connection flags you
gave, and begins with `KENSA_NO_AGENT=1` when that was set. It never prints
a password; supply it again. A `kensa recover` command repeats
`--acknowledge-quiescence` only for an entry it applies to (unknown
quiescence or recorded deadman legs). When you did not acknowledge, the
output says which entry's command recovery refuses without it, once you
have confirmed quiescence. An entry restored now whose recorded legs are
its only flag needs none: recovery cancels its legs first. In agent mode on a machine without the marker,
`kensa recover --host` prints the command of the newest refused entry only,
then the recovery to run again after it, as `--start` does. The token binds one
transaction to the identity just observed. When the transaction recorded
no identity and the host answers without one, the token names no machine
and is accepted on any host that answers the same way. It is not a secret and not an
authorization. A token printed for another transaction, or before the
host's identity changed, does not match: the command refuses again and
says why. A token overrides only the identity check. It never clears
unknown quiescence or recorded timers.

Confirm the machine before you accept a token. A token cannot tell two
machines apart when they answer the same way:

- Unmarked machines cloned from one image share the machine-id and host
  keys. For a transaction recorded without an identity, they produce the
  same token, so accepting it on the wrong one writes one machine's
  pre-state onto the other.
- A full clone taken after Kensa ran, with nothing regenerated, carries
  the source's marker, machine-id and host keys. No check tells it from
  the source, and no refusal arises. Before you build a template or image
  from a machine Kensa remediated, remove `/var/lib/kensa/instance-id`
  along with `/etc/machine-id` and the SSH host keys.

**Agent mode.** `kensa recover` and `kensa rollback` open a second SSH
connection for the agent. Before the agent is copied or started, they read
the identity over that connection, without writing, and refuse unless it
reaches the same machine as the first read, with the marker present on
both. A machine that cannot hold the marker is bound instead by an equal
machine-id and an equal complete SSH host-key digest, with no marker on
either connection. The refusal names both identities and says that nothing was
restored and the agent was not started. Recovery starts no agent when no
transaction it would act on matches the host or is accepted by a token. In
agent mode, a recovery that would restore an entry refuses when the agent
was not started, before anything is canceled, recorded or restored,
instead of restoring without it. With
`KENSA_NO_AGENT=1` no agent starts and this check does not run.

When a token accepts a machine that has no marker, as for a transaction
recorded by an earlier release, `kensa recover --txn` and `kensa rollback
--txn` give it one before the agent starts. They first check the refusals
the store decides for that transaction and refuse, writing nothing, if any
applies; a few rollback refusals are decided after the write. They then
write the marker, read it back, and bind the agent to the marked machine.
If the run fails after that, the marker stays, and the error names the
machine that was marked. A machine that cannot hold the marker is bound by its
machine-id and SSH host keys instead, which cannot tell apart clones that
share both. With `KENSA_NO_AGENT=1` this write does not happen.

**A replaced machine.** An unfinished transaction refuses new work under
its host name (see
[One unfinished transaction per host](#one-unfinished-transaction-per-host)).
When the machine it changed is gone and another machine answers under the
name, recovery refuses the transaction there as `target_mismatch`. When
the new machine can be told apart from the recorded one, the refusal
names this command:

```bash
kensa recover --host HOST --txn UUID --acknowledge-quiescence
```

Run against the new machine, it records a gate clearance for that machine
only. With `--accept-target` added it records none. If the machine has no instance marker, it writes one first and says
so. It restores, cancels and resolves nothing, and it exits nonzero. The
transaction stays unfinished, with its timers, flags and pending steps,
and it is still refused on the new machine. After that:

- New work under the host name is admitted on the cleared machine, after
  a read of its identity that writes nothing. Its own rollbacks and
  recoveries are admitted there too.
- Any other machine under the name, including the recorded one, stays
  refused. The refusal names the cleared identity and the observed one.
- An acknowledgment of the transaction on the recorded machine drops the
  clearance.
- A transaction holds one clearance. Clearing it on another machine
  replaces the earlier clearance, and the earlier machine is refused again.

The new machine is told apart only when its marker differs from the
recorded one, and its machine-id and host-key digest are both read and
both differ from the recorded values. A machine cloned from the recorded
machine's image is refused with no clearance, and the refusal names the
parts that match. On such a replacement, regenerate the machine-id (remove
`/etc/machine-id`, run `systemd-machine-id-setup`) and the SSH host keys
(remove `/etc/ssh/ssh_host_*`, run `ssh-keygen -A`, restart sshd), and run
the command again. Never do this on the recorded
machine while its deadman may still fire: the refusal lists the checks to
run there as root first. When the transaction recorded no machine-id, or
not every host key, no machine can be told apart, and only the recorded
machine, with its marker, can finish the transaction.

**Limit.** Only a transaction that recovery checks can be cleared: an
interrupted one, a recovery that did not finish, or one with recorded
timers. A run whose own rollback left steps pending, which `kensa rollback
--txn` finishes, cannot be cleared, and acknowledging it does not clear
it. It keeps its host name refused on a replacement machine until it is
finished on the recorded machine. The gate is per host name, so the
replacement reached under another configured name or address is not held
by it, while work under the old name and the rollback of that transaction
stay refused there. Otherwise only an edit of the store removes it, and
that is not supported.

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
| `--prune N` | Delete eligible history older than N days, including each deleted transaction's journal/resolution metadata. Keeps open PREPARE data and its explicitly linked session, every transaction that still holds its host, and recorded deadman timers, each with its session (see below). **Destructive**; long-only. |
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
Terminal history remains prunable, with two exceptions that are kept with
their sessions, however old:

- a transaction whose deadman timers are still recorded, counted as
  `active deadman retained`;
- a transaction that still holds its host (see [One unfinished transaction
  per host](#one-unfinished-transaction-per-host)): a step still to restore
  or a completion that is unknown, whatever its status, counted as
  `unfinished transaction retained`. Its pre-states are what finish it, so
  prune never releases a host.

The summary labels open journal entries as `open PREPARE retained`. None of
the retained counts is a count of metadata that was deleted. Deleting an eligible session removes its deletable transactions,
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
path, when one was scheduled. Before remote Arm, Kensa stores an arming sentinel; before first Apply it
replaces that sentinel with exact scheduler identities. A successful inert Arm
clears the sentinel, but a crash in that reply window leaves a conservative
gate for acknowledgment. In agent mode the sentinel records the target's
boot id and is held like a timer of the kensa agent process: the
acknowledgment releases it only by the boot-id rule. Fire time is informational only. The default timer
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
