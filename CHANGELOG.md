Changelog
=========

All notable user-visible changes to kensa are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/) loosely:
sections grouped by category (Added / Changed / Deprecated / Removed
/ Fixed / Security) under each release heading. Pre-1.0 we ship
unreleased changes under `## Unreleased` and stamp them at tag time.

The CLI is governed by GNU/POSIX conventions. Long-form flags are
the canonical names; short forms are listed in `cmd/kensa/flags.go`.

Compare any two releases at
<https://github.com/Hanalyx/kensa/compare/v0.13.0...v0.14.0> (swap the tags for
any pair).

## Unreleased

### Fixed

- **A check no longer passes when it could not read the host.** These
  checks passed on a read that failed or was denied, and now report
  `error`:
  - `package_state` with `state: absent`, `package_absent` and
    `dpkg_absent` pass only when the rpm or dpkg database answers for the
    package. A database that cannot be opened, or a host where neither
    answers, is an error. A package that dpkg holds or left partly
    installed now fails.
  - `file_absent` passes only when the directory that would hold the path
    can be read and searched and does not list it. A symbolic link is
    followed to its target.
  - `service_state` with `enabled: false` or `active: false` passes only on
    a state `systemctl` prints, or, for `enabled`, when no unit directory
    holds the unit's file, a link that enables it in a `.wants`,
    `.requires` or `.upholds` directory, or, for an instance such as
    `getty@tty1`, its template. For `enabled`, the scan identity must also be
    able to read every unit directory, because `systemctl` reports a unit
    as disabled when it cannot read the link that enables it. A host where
    `systemctl` is missing or cannot reach systemd is an error.
  - `systemd_target` with `not_expected` passes only when
    `systemctl get-default` names a target and the scan identity can read
    every unit directory. Otherwise `systemctl` can report the vendor
    default in place of the target an administrator set.
  - `kernel_module_state` reads loaded modules from `/proc/modules` instead
    of `lsmod`, whose absence read as "not loaded". The `blacklisted` state
    reads `modprobe -c` and needs an exact `blacklist NAME` line; it no
    longer matches commented lines or longer names. Both states report an
    error when a modprobe configuration file cannot be read. The `disabled`
    state also reports an error when the module index for the running
    kernel cannot be read, because modprobe then reports any module as not
    found.
  - `audit_rule_exists` reports `error` when `auditctl -l` fails, and `fail`
    when `auditctl` is not installed. Both were `skipped` with reason
    `evidence_unavailable`, which no check gives now.

- **A check reports `error`, not `fail`, when it could not read the host.**
  A failed or denied read gave `fail`, a finding about the host that was
  never observed. It is now an `error`, while an answer, including a
  subject proved absent, still passes or fails:
  - `sysctl_value` reads the key's file under `/proc/sys`, which `sysctl`
    itself reads, so it no longer needs `sysctl` installed. A key with no
    entry, or an entry the scan identity cannot read, is an error. A key
    naming an interface whose name holds a dot uses `/` for that dot, as
    in `sysctl`.
  - `package_installed`, `package_state` with `state: present` and
    `dpkg_installed` fail only when a package database answers that the
    package is not installed. A database that cannot be opened, or a host
    where neither rpm nor dpkg answers, is an error. A package that dpkg
    holds now passes.
  - `file_exists`, `file_permissions`, `file_content` and
    `file_content_match` fail for a path proved absent, and report an
    error for a path the scan identity cannot reach or read.
  - `service_enabled`, `service_active`, and `service_state` with
    `enabled: true` or `active: true`, report an error when `systemctl`
    prints no unit state and the unit's file exists, and, for
    `enabled`, when a unit directory cannot be read.
  - `systemd_target` with `expected` reports an error when
    `systemctl get-default` names no target or a unit directory cannot be
    read.
  - `sshd_effective_config` reports an error when `sshd -T` fails or does
    not print the key. `mount_option` reports an error when `findmnt`
    fails other than by finding no mount. `selinux_state` reports an error
    when `getenforce` fails or prints no mode. `apparmor_state` judges the
    exit status `aa-status` defines, and reports an error for one that
    says it could not read the state.
  - `grub_parameter` reports an error when `/proc/cmdline` or
    `/etc/default/grub` cannot be read. A missing `/etc/default/grub`
    still fails.

- **`grub_parameter` no longer passes on a different value in
  `/etc/default/grub`.** The persistent setting passed when the line held
  the parameter's name anywhere, so `audit=0` or `audit_backlog_limit=8192`
  satisfied `audit=1`. It now needs the parameter with the expected value
  as a whole word in the value of `GRUB_CMDLINE_LINUX` or
  `GRUB_CMDLINE_LINUX_DEFAULT`, and the last occurrence wins, as on the
  running kernel's command line.

- **A check that asks for nothing is refused.** A rule is refused at load,
  and such a check reports `error` without reading the host, when
  `service_state` sets neither `enabled` nor `active` or sets one to a value
  that is not true or false, `mount_option` lists no options, or
  `audit_rule_exists` holds only comment lines. A check that asked for
  nothing passed before, and a non-boolean `enabled` or `active` was read
  as false.

### Security

- **`kernel_module_state` no longer puts the module name in a shell command
  unquoted.** The `blacklisted` state built a `grep` command with the name
  as written in the rule. A name that is not letters, digits, `_` and `-`
  is now refused at load and reports `error` without reading the host, and
  the `blacklisted` read does not contain the name.

### Changed

- **CI checks specs with Specter v0.16.2**, up from v0.15.0. Both Specter
  jobs install only the pinned release archive and verify it against its
  SHA-256. The spec sync job no longer falls back to building Specter from
  source when the archive is unreachable. The strict coverage job never had
  that fallback and depends on the sync job, so the fallback could not keep
  CI green, and v0.16 source builds need a newer Go than this module uses.
  `specter doctor` now runs after the test results are ingested, because
  v0.16 fails its coverage check without them. `make spec-doctor` stops
  with a message naming `make spec-coverage-loopback` when there are no
  results yet.

- **CI fails on new vague Tier 1 criteria.** `specter check --concrete`
  reports 378 Tier 1 acceptance criteria that state neither inputs nor
  expected output. They are listed in `specs/concrete-baseline.txt`. CI
  fails when a Tier 1 criterion missing from that list is vague, when a
  listed criterion is no longer vague and still listed, and when the list
  gains an entry. A pull request is compared with main, and a push with the
  commit before it. A failed lookup of the earlier list fails the job; only
  a revision without the file skips the comparison.

- **CI fails when a constraint that requires evidence lacks it.** A spec
  constraint can declare `evidence_required`. `specter coverage
  --constraints` reports missing evidence for such a constraint but exits 0,
  so CI now fails on it. No constraint declares the field yet.

- **CI runs `specter check --test`**, which fails on a test annotation that
  names a spec or criterion no spec declares. Eleven such annotations are
  gone. Ten named criteria that their specs only reserve as deferred. They
  sat on placeholder tests that skip, so they never counted as coverage.
  The eleventh named a spec that does not exist. Its test still runs, with
  no annotation, because no spec declares the drop-in behavior it checks.
  The Go test that checks these references no longer treats a reserved
  criterion as declared.

## v0.14.0 (2026-12-17; release candidate)

Candidate stamp only. This version has not been published. The date records
candidate preparation, not an approved publication date.

### Added

- **A remediation a handler declined before changing anything is
  reported `refused`.** `api.TransactionStatus` gains `StatusRefused`,
  `api` gains `ErrRefused`, and the event stream gains a `Refused` event
  with `api.RefusedData` (rule id and reason). A transaction is `refused`
  when its first step's handler declined before any change. For a step
  whose state Kensa captures, the engine reads the state back and the
  refusal stands only if it equals the captured pre-state. For a step
  Kensa cannot capture (grub_parameter_set and grub_parameter_remove),
  nothing is read back: the status rests on the handler refusing before
  any change, which a unit test of its read-only probes covers. A
  refused result has `HostUnchanged` true, `Error` nil, one step whose
  `Detail` is the handler's reason, and a signed envelope whose decision is
  `refused`. It publishes `Refused`, not `RolledBack`. A handler refuses by
  returning `fmt.Errorf("<reason>: %w", api.ErrRefused)` from Apply. A
  manual rollback of a refused transaction is refused before any change,
  because nothing was applied, and a session holding only refused
  transactions is not offered for rollback. A refused rule's outcome is
  `fail` after a failing check (the host is unchanged and the rule still
  fails), with the refusal as its detail; `kensa remediate` shows it as a
  `REFUSED` row with the reason and counts it among the failures, as
  `2 failed (2 refused, host unchanged)`. After a check that could not
  run, the outcome is `error`; its row gives the reason and says the
  verdict is not known, and the tally counts it among the errors the same
  way. `kensa history --stats` lists `refused`, and the PDF
  remediation summary counts it.

- **A skipped outcome says why it was skipped.** `api.RuleOutcome` gains a
  `SkipReason` field of the new type `api.SkipReason`. It is set only when
  the status is `skipped`, and is empty on every other outcome. The values
  are `platform_not_applicable` (the rule's platforms exclude the host),
  `implementation_unavailable` (no implementation of the rule could be
  selected for this host), `configuration_required` (a set comparison has no
  declared members), `evidence_unavailable` (the host cannot be read for the
  fact, such as the audit ruleset without `auditctl`) and
  `ambiguous_evidence` (the check cannot prove the state either way). Two
  skips give no reason, because the cause is not known where they are
  decided: a command check's `not_assessable_exit`, and a rule that could
  not be loaded because a variable it uses is undeclared. A multi check gives
  a reason only when all its skipped checks agree. Only
  `platform_not_applicable` takes a rule out of scope; consumers should treat
  an empty or unrecognized reason as in scope and not assessed. `-o json`
  carries it as `SkipReason`, and `-o jsonl` and native evidence output as
  `skip_reason`, on skipped rules that have one; the key is left out
  otherwise. The status, detail and error of every outcome are unchanged.
  This is additive.

- **A remediation reports a compliance verdict per rule, and says whether
  a committed change was verified.** `api.RemediationResult` gains
  `Outcomes`, one `api.RuleOutcome` per rule, index-aligned with
  `Transactions`, as a scan already has. `api.TransactionResult` gains
  `Verified`, true only when the change committed and the rule's own check
  ran after the apply and passed; the signed post-apply re-check result in
  the evidence envelope is the authority for it, and `Verified` is neither
  signed nor persisted. An outcome is `pass` for a rule that already passed
  or a `Verified` commit, and `fail` when the check failed before the change
  and the host was left unchanged or the change is staged until a reboot.
  Only a pass is checked again: when a later rule may have changed the
  host, the check of each pass decided before that rule runs again after
  the last rule; one that now fails becomes `fail`, and one whose check
  cannot run becomes `error`. A `fail`, `error` or `skipped` outcome
  reflects the host when its own rule ran. Everything else is `error`,
  including a commit that is not `Verified`, a host left changed without
  that proof, and any outcome other than a `Verified` commit after a check
  that could not run before the change. A skip carries its `SkipReason`
  when it has one reason. `-o json` for
  `remediate` carries `Outcomes`, and every transaction in `-o json` output
  for `check` and `remediate` now has a `Verified` key. This is additive.

- **`api.Kensa.RollbackCheckedTarget`, `api.TargetIdentity` and
  `api.TargetIdentityError` roll a transaction back only on the machine it
  changed.** `RollbackCheckedTarget(ctx, host, txnID, RollbackTargetOptions)`
  reads the connected target's identity before any inverse. It refuses with a
  `*TargetIdentityError` when the target is a different machine, cannot be
  verified, or the read did not complete. The error carries the class
  (`target_mismatch`, `target_unverified` or `target_probe_unknown`), the
  recorded and observed identities and, where an override is offered, a
  token. `errors.Is` matches `ErrTargetMismatch` or `ErrTargetUnverified`.
  Passing the token back as `RollbackTargetOptions.AcceptTarget` accepts that
  one observation for that one transaction. The token binds the transaction
  to the two identities. It is not a secret and not an authorization. The
  zero options are strict. When the configured engine does not implement the
  new `api.TargetCheckedRollbacker`, the method refuses with
  `ErrTargetUnverified` and does not fall back to an unchecked rollback.
  `JournalEntry` and `TransactionRecord` gain a `TargetIdentity` field;
  `Log.Get` fills it, and the records `Log.Query` returns leave it nil. All of
  this is additive. `Kensa.Rollback` checks no identity, and now waits for the
  host's lock (see Changed).

- **`pkg/kensa.DescribeCorpus` and `DescribeCorpusFS` report which rule
  corpus a verdict was measured against.** A scan result names the host
  context but not the corpus, and `kensa-rules` can be updated without the
  engine. The result carries the declared `Version`, read from the new
  `rules/.corpus-version` marker, and a `sha256:` `Digest` over each rule
  file's path and content. `Source` says which of the two identifies the
  corpus: `declared`, `computed` (no marker, as in a source checkout) or
  `none` (rule paths and no directory). The `kensa-rules` rpm and deb, the
  with-rules tarball and the embedded `rules` package carry the marker.
  `make docs-check` fails when it differs from `VERSION`, comparing the two
  with only surrounding whitespace trimmed, as `DescribeCorpus` reads the
  marker. `DescribeCorpus` identifies the directory corpus only. Rule paths
  passed together with a directory are loaded by `LoadRules` but are not
  covered by the result, so a caller that passes them records them itself.
  A directory or tree with no rule files is an error, even beside rule
  paths that `LoadRules` would load, so the marker's version is never
  reported over no rules.
  The release snapshot check now expects the marker in each package payload
  and checks that it equals `VERSION`. `api/` is unchanged.

- **`api.ScannerWithTarget` and `api.RemediationTarget` tell a scanner which
  host and fleet it is remediating, and `api.Plan.FleetID` carries a plan's
  fleet.** `api.ScannerBackend.Remediate` carries
  no host, so a scanner could not label its transactions. `Kensa.Remediate`
  now prefers a scanner that implements `ScannerWithTarget` and passes it a
  `RemediationTarget` built from the `HostConfig` it connected: the hostname,
  the fleet ID and the capability overrides. The target holds no credential,
  so a password or key path never reaches a scanner. `api.Plan` gains a
  `FleetID` field beside `HostID`; `Kensa.Plan` leaves both empty, as it
  already did for `HostID`. All three are new. No existing `api/` signature
  changes and no existing field changes its meaning, and a scanner that does
  not implement the interface is dispatched as before. `Kensa.Remediate` and
  `Kensa.Execute` do behave differently; see the Compatibility bullet under
  Fixed.

- Library callers can now tell a held host apart from other failures. When
  Kensa refuses new work on a host because an earlier transaction there is
  unfinished or keeps retained deadman work, because the host a deadman was
  armed on is not known, or because the store could not be read to check,
  the error matches api.ErrHostHeld, and errors.As with *api.HostHeldError
  gives the kind of hold, the holding transactions with their recorded
  hosts, and the refusal text. This holds on a run's result and on a
  rollback's error. A store read failure still unwraps to the store's
  error, and so does the *api.HostHeldError. A rollback of a transaction
  whose remote quiescence is unknown is refused as an unfinished hold
  naming that transaction. A rollback refused because a newer transaction
  must be undone first is not a hold. Status and refusal text are
  unchanged.

- kensa.CheckStore reports, without migrating the store or taking a write
  lock, whether a store exists, its version, whether opening it would
  migrate it, and the interrupted transactions from an earlier release
  that would make the open refuse. It creates nothing for a missing store.
  It leaves the store, its write-ahead log and its shared-memory file byte
  for byte as they were, also when the store's directory is not writable
  and beside another process writing the store. It returns an error, not
  an answer, when the store is opened, written or closed during its read,
  naming any log file its read-only open may have created in place of one
  a closing writer removed, or when the store has a write-ahead log with
  no shared-memory file. kensa.ErrInterruptedLegacy matches the open's
  refusal with errors.Is.

- HostConfig.HostUUID, an optional id for one host. When a library caller
  sets it, Kensa sets it on each transaction or plan for the host that
  carries none, a transaction that reaches PREPARE records it on its recovery
  journal entry and transaction record, and new work on a host is refused
  by that id as well as by name: an unfinished transaction or retained
  deadman work recorded with the same HostUUID refuses new work on the
  host whatever host name it recorded, so a host whose address changed
  stays held by work recorded under its old address. A manual rollback
  (which also waits for a newer change) and recovery's newest-first order
  match on the HostUUID recorded on the transaction they act on: a
  rollback is refused under a newer transaction with the same recorded
  HostUUID whatever host name it recorded, and an exact
  --accept-unrestorable that names such a transaction covers it. The
  refusal names the holder, the host and HostUUID it recorded, says it is
  held by host id, and prints a recover command for the recorded host;
  api.HostHolder, api.JournalEntry, api.Transaction,
  api.TransactionRecord, api.Plan and api.RemediationTarget carry the
  HostUUID. A run stored before PREPARE records none. Empty, the
  default, keeps matching by name alone. FleetID is unchanged and does not
  hold a host. The CLI sets no HostUUID, but honors one a library caller
  recorded in a shared store, and `kensa history --format json` gains a
  HostUUID field.


### Changed

- **`kensa remediate --format` refuses a value it cannot write.** A value
  other than `table` or a format with a remediation writer (`csv`,
  `evidence`, `json`, `oscal`, `pdf`, `text`) exits 2 before the host is
  reached. It used to print text.

- **`kensa remediate --oscal` checks its destination before the host is
  reached, and refuses a path written under `/dev`, `/proc` or `/sys`.** A
  directory, a file in a missing directory, and an existing file or a new
  name that the kernel says the real user and group ids may not write exit
  2 before the host is reached. They used to print a warning after the run
  and exit 0. A path written under `/dev`, `/proc` or `/sys`, such as
  `/dev/stdout`, `/dev/null` or a `/dev/fd/N` from process substitution,
  or a dangling link whose end is there, used to be written and now exits
  2 before the host is reached; write the OSCAL document with `-o oscal`
  to stdout, or `-o oscal:PATH` to a file. An `--oscal` write that fails
  after the host is reached exits 1 and names the rollback session, as
  `-o oscal:PATH` does.

- **Without the agent, a remediation step whose handler returns no result
  and no error now fails, as it already did with the agent.** It was counted
  as applied.

- **`kensa remediate` reports each rule by its outcome.** The live rows
  follow the outcome: `FIXED` only for a commit the rule's check verified,
  and `ERROR` for a commit it did not verify and for a rolled-back,
  partially applied or recovered transaction whose result is not known. A
  rule with no implementation for the host reads `SKIP`, as in `check`,
  where it read `ERROR`. A rule whose pass no longer holds after the last
  rule gets a second row, which replaces the first in the tally. In the
  buffered text report, each row names its outcome before what Kensa did,
  such as `error: applied (unverified)`, and the tally reads `N applied, N
  already-compliant, N staged (reboot required), N rolled_back, N refused
  (host unchanged), N stopped (host unchanged), N failed after a later
  rule, N errors, N skipped`,
  counting each rule once so the counts add up to the number of rules. A
  partially applied, failed-rollback or recovered transaction without a
  recorded error used to count as skipped; it now counts as an error.
  `stopped (host unchanged)` counts a failing rule whose transaction ended
  in an error with the host unchanged. `failed after a later rule` counts a
  pass whose check failed when run again after the last rule, and its row
  gives the reason. `-o csv`, `-o pdf` and native evidence output still
  report each transaction's status.

- **OSCAL marks a remediated control `satisfied` only when the rule's
  check verified the change.** Committed records without a verified
  post-apply re-check, including records of rules with no check and
  records written with the re-check off, are now `not-satisfied`, with
  reason `other` and a remark, where they were `satisfied`. This applies to `-o oscal` for
  `remediate` and to `pkg/kensa.ExportOSCAL` and `WriteOSCAL` for any
  stored record, so committed records written before the re-check existed
  now export as `not-satisfied`. `-o oscal` for `remediate` also marks a
  pass revised after a later rule `not-satisfied`, with reason `fail` (or
  `other` when its check could not run again) and a remark naming the
  revision. `ExportOSCAL` reads only the stored record, which holds no
  revision; the new `pkg/kensa.ExportOSCALForOutcome(envelope, outcome)`
  exports a live result with the rule's outcome, as `-o oscal` does.
  None of these verify the envelope's signature.

- **Compatibility: refusals before any change move from
  `rollback_failed` to `refused`.** These cases reported `rollback_failed`,
  with `HostUnchanged` false and a `RolledBack` event, although nothing was
  applied or rolled back. When the refusal is the transaction's first step
  and the host is confirmed unchanged (for the grub mechanisms, which Kensa
  cannot capture, the handler refused before any change), they now report
  `refused`:
  - audit_rule_set: a line that would duplicate an audit rule already in
    `/etc/audit/rules.d`, or that cannot be shown to differ from one, and
    the refusals when the drop-in, the rules directory or the host facts
    the comparison needs cannot be read;
  - grub_parameter_set and grub_parameter_remove: a host the boot guard
    cannot arm on;
  - sysctl_set, mount_option_set and kernel_module_disable in agent mode:
    a file whose hard links or extended attributes a rewrite would lose, or
    cannot be read;
  - agent mode: the restorability gate before Apply.

  A refusal at a later step, after earlier steps applied, still reports
  `rollback_failed`, as does a refusal inside a shell command. Other
  refusals not listed above may report either status. A refusal at
  capture, and a refusal before any step runs (another transaction
  unfinished on the host, a retained deadman timer), still report
  `errored`. A program
  that switches on `TransactionStatus` or on the event kind adds a
  `refused` branch: the host is unchanged and there is nothing to roll
  back. Stored records are not rewritten. `kensa remediate` still exits 0.

- **Agent-mode `kensa remediate` now writes Kensa's instance marker before
  the agent starts, and refuses a target it cannot identify.** On a target
  with no instance marker `/var/lib/kensa/instance-id`, it writes the marker,
  creating `/var/lib/kensa` when it is missing, before the agent is copied,
  then binds the agent to that marked machine. Nothing outside
  `/var/lib/kensa` is written before the agent starts: only the marker, the
  directory when it is missing, and, if the write is cut off, a temporary
  `.instance-id.*` file there. A host whose stored
  unfinished or retained work refuses new work is refused before the marker
  write. Before the marker write it also finishes the capability probes and
  the OS read over the connection that read the target's identity; if
  either gets no answer, the run is refused with nothing written: no
  marker, no agent copy and no transaction, and an existing marker is left
  unchanged. It refuses a target whose identity read fails, whose marker is
  present but cannot be read by the connecting account, whose marker is
  present but does not hold a valid instance id, or on which it cannot
  write and read back the marker. v0.13.0 checked no target identity and
  remediated such a target. The refusal names the target and the reason,
  and says whether the marker was written. `KENSA_NO_AGENT=1` remediates it
  without the agent; a marker that cannot be read, or a write that was
  denied, usually needs `--sudo`. A malformed marker is never replaced: once
  it is checked, remove it by hand, or, when it is the machine's own damaged
  marker, write back the instance id its earlier transactions recorded, which
  keeps them able to roll back and recover.
- **Unchecked `api.Kensa.Rollback` now waits for the host's lock.** While a
  remediation run by the same engine holds the per-host lock,
  `Kensa.Rollback` (and so `pkg/kensa.Service`, which embeds it) waits for it instead of
  refusing at once over the unfinished transaction. The wait ends when `ctx`
  ends, with the context's error. A caller that relied on the immediate
  refusal should pass a context with a deadline.

- **`kensa recover --txn` pairs with `--acknowledge-quiescence`,
  `--accept-target`, or both.** `--txn` alone is still a usage error, and so
  is either flag without `--txn`. `kensa rollback` gains `--accept-target`,
  which applies to `--txn` only.

- **Transactions recorded before this release carry no target identity, and
  their compensation needs a token.** The store migration never infers an
  identity for history. `kensa recover` and `kensa rollback --txn` refuse
  such a transaction as `target_unverified` and print the command that
  accepts it with its token, once you have confirmed the machine. In agent
  mode, the default, that command first writes Kensa's instance marker to a
  machine that has none, as described below, and binds the agent to it.
  `kensa rollback --start` accepts no token, so it refuses a session that
  holds such a transaction before any inverse. When every refusal offers a
  token, it prints the commands newest first. On a machine with the marker,
  and with `KENSA_NO_AGENT=1`, it lists every transaction's `kensa rollback
  --txn` command; run them one at a time, in that order. In agent mode on a
  machine without the marker, it prints only the newest transaction's
  command, because that command can write the marker, which changes the
  other tokens (a machine that cannot hold the marker keeps them), followed by the `kensa rollback --start` command to run after it,
  which lists the rest. `kensa recover --host` follows the same rule when
  more than one refused entry offers a token. In agent mode on a machine that
  answers without an identity, `--start` lists no command: the agent cannot
  be bound to it. It names `KENSA_NO_AGENT=1` and what direct SSH does not
  give. With `KENSA_NO_AGENT=1` set, the token commands and the commands to
  run again begin with it.

  **Migration:** the store moves to format 7. It adds nullable columns for
  the recorded identity and a host id (journal entries and transactions),
  for a gate clearance (transaction resolution) and for the outcome of each
  rollback record. Migrations 5 to 7 rewrite no existing row. As
  before, stop all Kensa processes and take a consistent backup before you
  upgrade.

- **Agent mode refuses to admit rule changes when `/proc` belongs to another PID
  namespace, or when the kernel has no `/proc/<pid>/task/<tid>/children`.**
  In either case the agent cannot read which processes it started, so it
  could take unfinished command work for finished. The namespace is read
  from `NSpid` in `/proc/self/status`. The refusal comes before any rule
  change and names `KENSA_NO_AGENT=1`; the target marker, agent install, and
  capture may already have run. The RHEL 8.10 and Rocky 8.10 kernels
  checked have the child list. The agent also refuses rule changes if it
  cannot read `/proc/self/status` or find an `NSpid` line there.
  Set `KENSA_NO_AGENT=1` to use the direct path on such a host.

- **`api.Kensa.Remediate` and `pkg/kensa.Service.RemediateWithProgress`
  return partial progress with an error.** Completed transactions and their
  evidence remain available, and every non-nil result carries the requested
  `HostID`. The original error is returned unchanged and remains authoritative.
  The next entry describes cancellation with the shipped runner. After
  dispatch, the API preserves a custom scanner's error.
  A partial result records progress and gives no permission to replay the
  operation. Retry policy follows the error. For example, an
  `api.ErrRecoverActive` refusal may be retried after recovery finishes.
  The partial result itself grants nothing. A backend returning neither a
  result nor an error now returns a nil result and an error instead of
  panicking. OpenWatch and the Kensa CLI are the known consumers.
  Compatibility for other consumers is unassessed.
  Check both return values. If `err != nil`, treat the operation as failed
  and keep any result. Discarding it can lose evidence of changes to the host.

- **`api.Kensa.Remediate` and `pkg/kensa.Service.RemediateWithProgress`
  return the context's error when cancellation or a deadline stops a
  remediation part-way with the shipped runner.** Both entry points
  check for cancellation after connecting and before dispatch. The API
  also checks at entry. A custom scanner controls its own result and
  error after dispatch.
  - With the shipped runner, if cancellation stops requested work,
    callers receive `ctx.Err()` itself, either `context.Canceled` or
    `context.DeadlineExceeded`. Some such calls previously returned nil.
  - Cancellation before dispatch or during detection gives a nil
    result. The runner discards incomplete detection data.
  - After detection, the result keeps each transaction the engine
    returned, its Status and its envelope, which may be nil.
    Passing an envelope through does not verify its signature.
  - A rule that never started gets no result entry or errored history
    row. In two tests with a real store and simulated hosts, the previous
    code recorded an errored row for the unstarted second rule. One test
    canceled during Apply and the other canceled after a commit.
  - An initial rule check interrupted by the context gives no verdict, whatever
    it read, and its rule gets no entry. A canceled post-run recheck retains
    its earlier entry and revises that pass outcome to an error. Before,
    a check that passes on a nonzero exit, such as `dpkg_absent`, could
    read a command the context killed as compliant.
  - When the last rule's transaction ends committed or staged, or a check
    that finished before the context ended finds it already compliant,
    cancellation adds no error. The call error is nil unless the engine
    returned a separate error with the final transaction. The runner returns
    that error unchanged. A nil error does not prove the context stayed
    live. Each transaction's Status stays authoritative.
  - `Outcomes` keeps one entry per transaction. A pass decided before a
    later rule may have changed the host is settled before the call
    returns, as at the end of a full run. Once the context has ended, its
    check does not run again, and the pass becomes an error that wraps the
    context's error. So does a pass whose check the context ends while it
    runs again.

  The change moves no signature and adds no field or sentinel. Committed
  rules are not rolled back or replayed.

  **Compatibility:**
  - The CLI passes `context.Background()` to both the streaming and
    buffered remediation calls. Neither call sets a caller deadline.
  - OpenWatch gave conditional clearance for its own use. It must
    support partial results on context errors before updating its dependency.
  - Other consumers of `api/` are unassessed.

  **Operator-visible effect:**
  - With the shipped runner, callers can now see the context error
    where they previously received nil.
  - With the shipped runner, rules that never started leave no errored
    history rows when the context ends.

  **Migration:**
  - On a context error, keep the result. Record its transactions before
    returning. A `rollback_failed` or `partially_applied` entry is a host
    that needs attention, whatever the error says.
  - Match the error with `errors.Is`, not its text.
  - A missing entry means the result records no outcome for that rule.
    Its check may have run. A custom engine may have changed the host
    without returning a transaction. Check the host and transaction
    history to resolve any uncertainty before retrying. Never replay
    the run automatically from a partial result.
  - No stored data migrates.

- **Cancellation stops new transaction work while admitted work retains
  bounded completion grace.** A caller may wait past its deadline. Compensation
  imposes no new deadline while the caller is active; after cancellation each
  inverse has its own bound. Earlier eligible successful steps are restored.
  During a run, every production handler still skips its failed Apply; no
  production handler is qualified for the new generic failed-step
  restoration path. A later kensa rollback --txn of that run's outcome
  restores the steps left pending, whether its deadman covered them or
  their completion was lost and then acknowledged (see below).

  Lost completion, a nil command result, ambiguous SSH exit below zero or 255,
  a broken agent stream or expired grace records unknown quiescence, an
  explicit transaction error and HostUnchanged=false. Default crash-open
  recovery and manual rollback refuse that unknown state. After checking remote
  work has stopped, an operator uses paired --txn UUID and
  --acknowledge-quiescence flags with the host's connection flags. When the
  transaction has recorded deadman timers, the acknowledgment first cancels
  them on the host and is refused unless the host confirms each one gone, so
  the host must be reachable; when it is not, nothing is acknowledged and the
  gate stays. Only a root session's answers count: over a connection whose
  id -u is not 0, nothing is confirmed gone and the refusal says to rerun
  with --sudo. On a host where the deadman never ran, with no
  /var/lib/kensa/deadman, no rollback has fired when the nearest directory
  that exists above it is a real directory the session can search; a symlink
  or a directory it cannot search keeps the timers. An at(1) timer is found
  by the marker its queued job carries, never by its job number alone, since
  at(1) reuses numbers; a job without the marker is never removed. Timers
  held by the kensa agent process cannot be canceled. In agent mode, a run
  that arms them first reads the target's boot id and records it with them,
  and with the record it keeps while the arm is in progress, and refuses with
  nothing armed or changed when it cannot be read. The acknowledgment
  releases them only when the machine the identity check accepted reports a
  different boot id: they can no longer fire, but they may have run before
  the boot id changed, so the release itself records no restoration. A
  finished transaction keeps its status; an interrupted one then resumes its
  recovery, which records its own outcome. The reason is recorded with the
  acknowledgment and named in a note under the `kensa history` text listing.
  With the same boot id, or one that cannot be read, the acknowledgment is
  refused; timers recorded without a boot id are refused, naming the restore
  by hand. A different boot id does not show a reboot on a clone of the
  machine made after it was marked, which always reports another one. A
  container that shares its host's kernel reports the host's boot id, so
  restarting it does not change the boot id: reboot the container's physical
  host. A timer whose rollback
  already ran is reported as fired, not canceled. A timer reads as gone on any
  machine without it; recovery does not check that the connection reached the
  machine that armed it. There is no way to clear the record of a host that
  can no longer be reached. The gate then keeps refusing new work under that
  host's name, whether the caller names it or the SSH transport dials it, and
  any new work whose host name is empty, which is checked against every
  host's records.

  After any cancel, the acknowledgment restores an unfinished transaction
  from captured pre-state, which can overwrite changes made on the host since,
  and resumes a recovery that did not finish (see below). For any other
  terminal transaction it clears the flag and the admission gate, records an
  unsigned timestamp and runs no inverse; one with no recorded timers is
  cleared by UUID without --host or a connection. The refusal's
  acknowledgment hint always names a host and the connection flags. Then
  use kensa rollback --txn as a separate operator action. That rollback
  restores eligible successful steps and the steps still pending (see
  below); when a step is left, it returns non-success, preserves the
  original terminal status and names what is left. A conflicting nonempty
  stored host is refused. Current
  shipped Remediate and Execute paths store the connected host; older or
  custom records can still have an empty host, and they are not repaired. A
  timestamp is neither an audit event nor machine proof.

  **Behavior change:** recovery now refuses an interrupted entry with no
  terminal row and no stored host, through both the CLI and the library.
  Before this change, library recovery called with no host filter restored
  such an entry over the caller's connection. Supplying a host cannot
  establish which machine the entry changed.

  **Behavior change:** `kensa rollback --txn` now exits 1 when the rollback
  is incomplete or only partly restored a step. The JSON result is still
  printed on stdout, and stderr names what is left. Before this change it
  exited 0 in those cases.

  Recover selects unfinished transactions with no terminal record, with one
  exception: a recovery that did not finish. When the connection is lost
  while recovery restores a transaction, the outcome it records
  (rollback_failed, or errored when its evidence could not be signed) keeps
  the unrestored steps pending and says which steps were restored, which
  restorations may or may not have run, and which command resumes. A later
  recover resumes it: while its completion is unknown, a plain rerun refuses
  and names the acknowledgment; otherwise it resumes. The resume restores only
  the pending steps and records the outcome as manual rollback does, so the
  transaction becomes rolled_back only when nothing is left; a cut during the
  resume keeps the step pending and marks it unknown again. While recovery
  restores a transaction, the host is gated by that transaction's
  restoration gate: a record of its own kind, with no timer behind it, so
  it is released without any command to the host, and refusals name it as
  the restoration gate. Before its first restoring command, recovery
  records the gate and marks the restoration's completion unknown, in the
  same write that drops the timers it confirmed canceled, or on its own, for
  an entry with no recorded timers. Only the write that records an outcome
  with nothing pending removes the gate, so new work on the host is refused
  until then. A recovery killed while restoring leaves the gate and the
  unknown mark, and only the acknowledgment resumes it. A restoration that
  fails cleanly keeps the gate with its outcome known, and a plain recover
  resumes it. A step that fails every time keeps the host gated until its
  cause is fixed and a plain recover restores it, and recover names each
  such step and its cause on stderr; a step whose restoration completion
  was lost with the connection is not named as unrestored, since whether
  it restored is unknown, but as one that may or may not have run. A step
  that can never be restored keeps the host gated, and no command in this
  release clears that record. A restoration that
  fails with a definite error keeps its journal entry while a step is
  pending.

  **One unfinished transaction per host.** Apart from a gate clearance (see
  the target identity entry), a new transaction is admitted on a host only
  while no other transaction there is unfinished: one
  interrupted with no recorded outcome, or one whose record still lists a
  step to restore, has a completion that is unknown, or holds recorded
  timers or a restoration gate, whatever its status. The check and the
  transaction's first durable write are one step under the store's write
  lock, so two processes sharing a store are never both admitted. Run,
  ExecutePlan, Remediate and Execute also check before capturing, so a
  transaction refused there sends no capture or change command to the host;
  the read-only probes and the check still run. One that passes that read
  and then loses to another process is refused at PREPARE, after its
  capture's reads and before any change. The refusal names the
  unfinished transaction and the command that finishes it: a plain kensa
  recover for an interrupted transaction or a recovery that did not
  finish (while a Kensa process is still running the transaction, recover
  refuses and changes nothing); the acknowledgment first when a completion is unknown; kensa
  rollback --txn for a run whose own rollback left a step to restore,
  which recovery does not resume. A committed, staged, partially applied,
  rolled-back or recovered transaction with nothing left on its record, a
  failed one with nothing left on its record, and a scan do not hold the
  host. A record Kensa cannot read is never taken as an answer: the command
  is refused with nothing changed. A read that failed can be run again (a
  run's own pending steps whose check could not read its records are still
  routed to their rollback, which checks again). When a refusal by
  `remediate`, `recover` or `rollback --txn` comes from a stored value that
  cannot be decoded or converted, as in an edited store, it is named as
  permanent and prints the route to restore the host by hand, with a warning
  that a recorded deadman or restoration-gate timer may still be armed. The
  route names the transaction when only that transaction's record was read;
  a refusal from a check of every transaction on the host names none, even
  when the value is in the rollback's own safety record or journal entry. A
  recovery refused for a newer entry or for retained deadman work
  still also prints its advice to run recovery again. Read-only commands
  print the store's error alone. A few values are still read as zero when
  they do not parse, with no error: a transaction's started and finished
  times wherever its record is read or listed, a listed transaction's id, a
  journal entry's creation time and the history statistics' earliest and
  latest times. `kensa migrate`, which groups a host's transactions that
  have no session into one, refuses as undecodable a start or finish time
  that does not parse when it is that host's earliest start or latest finish
  among those transactions. A store file whose pages are damaged is reported as the
  database's own error. The cost: after an
  interruption, or a run or recovery whose own rollback left a step to
  restore, nothing new runs on that host until that transaction is
  finished. The rule holds per host name: another name or address for the
  same machine is not matched, and a transaction a library caller records
  with no host name is not seen by work on a named host. Interrupted
  transactions are still restored newest first, by the order in which they
  were prepared. This rule keeps a host name to one unfinished transaction,
  except beside a gate clearance, which admits new work on a replacement
  machine while the cleared transaction stays unfinished; the order matters
  there, and for a store written without this rule (an unreleased
  development build of this change) or one edited by hand. There, an older
  interrupted transaction beside a newer run with a step to restore is
  refused with neither restored, but one beside a newer committed change
  to the same target is restored under that change: recovery writes the
  older pre-state back and the newer transaction stays recorded as
  committed. Check such a host's later changes before recovering it.

  kensa rollback --txn is refused, before any change, while another
  transaction on its host is unfinished, naming the command that finishes
  that one; by the rolled-back transaction's own idle restoration gate,
  naming the plain recover that finishes it; and by a running gate or
  recorded timers. For a run's own outcome with steps still to restore, it
  now also restores the steps left pending, whether its deadman covered
  them or their completion was lost and then acknowledged, including a
  step whose Apply failed. Each pending step is checked first with
  recovery's identity check, against the steps the run recorded and the
  journal's intent: the intent is the step the run recorded (the journal's
  intent step where the run recorded none); the journal's step must name
  the recorded step's mechanism, and the recorded capturable flag must
  match that mechanism's handler. Each is
  restored only from a captured pre-state that passes, with the handler's
  own rollback, as the deadman or recovery would have. The run's other
  applied steps are dispatched as any manual rollback dispatches them,
  without that check. If a read the check needs fails, the rollback is
  refused with nothing changed and can be run again; if a stored value it
  needs cannot be decoded or converted, the refusal is permanent and names
  the by-hand route. The write is the same whether or not the deadman already ran, and a lost completion is refused until it is
  acknowledged. When every step the run recorded is
  restored, the transaction becomes rolled_back and its record resolves.
  A pending step Kensa cannot restore refuses the rollback before any
  change, and the refusal of new work says so rather than naming the
  rollback. Restore that step by hand from the pre-state kensa history
  --txn prints. No command in this release clears such a record, so that
  store keeps refusing new work on the host. A manual rollback records
  nothing durable while it runs and does not hold the host: new work
  started in another process while it runs, or between its check and its
  first restore, is admitted, so do not start new work on a host you are
  rolling back. A committed transaction whose rollback fails partway stays
  committed; that host is not refused for new work, so rerun the rollback,
  or restore the host by hand, before new work. An acknowledgment always lands once the
  transaction's own timers are confirmed canceled: its gate replaces them,
  idle, and keeps new work refused while the restoration waits. Recovery
  cancels a transaction's own recorded timers first, and a transaction that
  another one's retained work refuses keeps its gate in place of the timers
  it confirmed canceled. An idle gate, of a
  restoration not yet started, never refuses another transaction's
  recovery; the leg of an arm that was not confirmed always refuses it.
  Recover never resumes a run's own outcome.

  Pruning keeps open PREPARE data and a session explicitly linked from that
  journal. Legacy open entries without such a link do not protect a session
  header. Terminal outcomes remain prunable, with two exceptions kept with
  their sessions and reported separately: a transaction that still carries a
  durable timer identity ("active deadman retained"), until its timers are
  confirmed canceled or the operator acknowledges it; and any transaction
  that still holds its host by the admission rule, whatever its status: a
  step still to restore or a completion that is unknown ("unfinished
  transaction retained"), whose pre-states are what finish it.
  Other terminal journal and marker data are deleted atomically. A fully
  successful manual restore resolves its marker atomically, preventing later
  automatic replay.

  On a failure path, an unrestored or uncertain admitted effect keeps its
  direct-SSH deadman armed as the restorer of last resort. Kensa writes an
  arming sentinel before the remote Arm call, then records the exact systemd
  unit and each at(1) job number plus its transaction marker before the first
  Apply. A successful inert Arm clears its sentinel and records no gate; a
  crash between the sentinel write and that reply leaves a conservative gate
  that needs acknowledgment. A lost answer while arming refuses the arm
  rather than continuing with one scheduler. An at(1) reply that prints a job
  line from a session that exits 255 or below zero is such a lost answer: the
  arm is unconfirmed and the at job's leg is kept. Only an at(1) that refuses
  outright, with an exit from 1 to 254 and no job line, leaves the systemd
  timer as the only leg.
  A host where systemd is not PID 1 (no /run/systemd/system) arms at(1) alone,
  and recovery counts a recorded systemd leg there as gone, since no systemd
  timer can run on it. Run, ExecutePlan, Remediate,
  Execute, manual rollback and recovery restoration refuse later mutation on
  the same host while any recorded timer leg may remain, and while a
  restoration gate is held, except the idle gates described above. The gate
  is checked under
  the host name the caller gave or the record stores, and, on the bundled SSH
  transport, under the name that transport dials. It never asks the machine
  which host it is, so another name or address for the same machine is not
  matched. An empty host name is checked against every host's records. When the
  gate cannot read its records, it refuses the same way. Fire time is
  informational only and never clears the gate. It clears only after the
  owning commit path confirms cancellation, recovery confirms on the host that
  every recorded timer is gone, or an operator explicitly acknowledges after
  making the stated host checks. Admission never queries or clears another
  process's record.

  `kensa remediate` now exits 1 when any rule is refused by this gate or
  because its host has an unfinished transaction. Each refused rule is
  printed to stderr with its retained timers and the acknowledgment
  command, or with the unfinished transaction and the command that
  finishes it; the result document on stdout is unchanged and
  complete. Other failing or errored rules still exit 0.

  The deadman script writes its fired marker as its first effect, before it
  takes its lock, and a cancel that finds the marker keeps it. Commit-path
  systemd cancellation verifies both the timer and service, rejects empty or
  partial state, and treats a start job still queued for either unit as not
  canceled. The at(1) path rereads the fired marker after each cancellation
  stage and rejects a job that atrm says is already running. An at(1) that
  queues a job without warning while atd is not running is not detected: the
  job is listed and never runs, and on a host with at(1) alone that arm
  protects nothing. Agent cancellation
  reports whether rollback execution began; an already-started, already-fired,
  disappeared or older state-less response is not accepted as a clean cancel.
  Safety-marker writes and failed arm cleanup own independent budgets outside
  the near-expiry clamp. If arm cleanup cannot be confirmed, the result is
  unsafe and unknown rather than HostUnchanged=true. Direct-SSH cancellation
  treats nil completion and exit codes below zero or equal to 255 as unknown,
  keeps the timer record and never records it as canceled. The default remains
  120 seconds. A shortfall alone is a diagnostic, not a transaction error;
  uncanceled commits do not warn about unused clamps. Concurrent first store
  opens serialize only an actual migration. Opening an already-current store
  reads both schema probes in one snapshot without taking a write lock.

  Admission requires one nonempty host identity before arming a control-channel
  transaction. Current shipped Remediate, streamed Remediate and Execute paths
  stamp the connected host. An anonymous caller-supplied ExecutePlan transport
  can still supply no identity; that transaction now refuses before remote Arm
  or other host work. An empty admission key fails closed behind any retained
  record rather than treating the empty string as a shared machine identity.

  Every PREPARE, armed or not, is admitted under the store's write lock (see
  One unfinished transaction per host), so two processes sharing a store are
  never both admitted, whichever of them arms. An armed contender also checks
  again after its arm and before its first Apply, as a defense for a store
  written without that rule.

  TransactionResult.Error can accompany rollback_failed or partially_applied,
  and a resolved committed, staged, rolled_back or recovered outcome whose
  cleanup failed. Inspect Status, HostUnchanged and Error together. The outer
  runner returns the context error when cancellation stops requested work.
  See the remediation cancellation entry above for the completed-work
  exception. A separate error returned with the final committed or staged
  transaction still reaches the caller.
  ExecutePlan writes intent before mutation and takes the shared
  recovery fence; Execute or ExecutePlan immediately returns temporary
  api.ErrRecoverActive when recovery owns the store. Retry after it finishes.
  Recording a post-mutation session owns its context and attaches transaction
  and journal session linkage atomically. Error output and summary counts
  distinguish a physical status from an error that requires attention.

  **Compatibility:** OpenWatch's database upgrade is one way. Returning to
  any earlier release (v0.13.0 or older) after upgrading requires a
  consistent pre-upgrade database backup;
  changing only the library pin fails at store open. OpenWatch's own transport
  keeps earlier-step compensation and the failed-step skip. Manual Rollback
  can return a new unknown-quiescence refusal, with usable UUID clearance
  guidance even if host identity is empty. Remediate and Execute can be
  refused per host by a retained deadman. There is no library acknowledgment
  call; clearance means running kensa --db STORE recover against the same
  store. The source-reviewed adapter calls Remediate, Rollback and Plan; other
  paths and consumers are unassessed. OpenWatch
  itself has not been built or run against this change. Written consumer
  clearance and the independent review/release gates remain required.

  When a plan has no host identity, default SSH ExecutePlan derives the
  connected host from its transport before applying the gate. A caller-supplied
  transport that exposes no host identity and supplies a plan with no host
  identity is refused before a control-channel arm. Records written before host
  identity was available keep their stored grouping; this migration does not
  rewrite signed history.

  **Migration:** stop all Kensa processes and close old database handles,
  take a consistent backup including outstanding WAL data, then upgrade.
  Internal migration 4 adds private resolution metadata, durable timer-leg
  identity, a separate work-uncertainty flag, the order in which
  transactions were prepared (existing journal entries take their
  insertion order, and a recorded transaction whose entry is already gone
  is marked as recorded before the upgrade), and an old-reader guard,
  without rewriting signed history. If a store holds transactions interrupted
  under an earlier release, the migration refuses to proceed and leaves the
  contents unchanged. The error reports the total, lists up to five transaction
  IDs with their hosts and gives the count of any others. Run the earlier
  release's kensa recover against each affected host first.
  (When the store holds a WAL that was
  never checkpointed, closing it folds that WAL into the main file, so the
  file's bytes change while its contents do not.) The refusal covers the
  whole store: one such transaction on one host refuses every command
  against the store, for every host, until it is finished. The earlier
  release's recover must reach that host, so an interrupted transaction on
  a host that no longer exists or cannot be reached leaves no route in
  that store; start a new store, keeping the old one for its history. That
  recover also does not check for later changes: it restores an
  interrupted transaction's pre-state even under a later committed change
  to the same target, so check the host's later changes first. Do not mix old open handles, remove
  the guard, or lower the version to force a downgrade. The migration is
  one way: once this release has opened the store, v0.13.0 exits 1 when it
  opens it, with `converting driver.Value type string ("kensa-store:7") to
  a int`. To go back, use the earlier release with the backup taken before
  the upgrade, put back at the store's path (`.kensa/results.db` under the
  working directory unless `--db` names another). Older default
  remediation binaries may first bootstrap the agent cache and handshake
  before store open, as in their ordinary run; the guard prevents database
  payload access and handler dispatch. Transient WAL/SHM may still appear.

  **Transactions left by v0.13.0 or earlier:** older releases record no
  timers for an interrupted transaction, so recovery cannot cancel them:
  they stay armed after recovery and can still fire later and revert the
  host, including new work done since. Before upgrading, recover
  interrupted transactions with the old binary, or let their timers fire
  first; the upgrade refuses a store that still holds one. A rollback_failed
  or errored transaction recorded by an older release has no record of what
  is left to restore, so after the upgrade it does not refuse new work on
  its host: roll it back with the old binary, or check the host, before
  upgrading.
- **Boolean flags show `[=true|false]` in help and the man page.** The flag
  library, `spf13/pflag`, moved to v1.1.0, which prints the explicit value
  syntax it accepts, for example `--sudo[=true|false]`. Parsing is unchanged.

- **`audit_rule_exists` checks that a loaded rule covers the requirement.**
  A host that watched writes to `/etc/passwd` under
  `audit_rules_usergroup_modification` failed `audit-file-passwd`, whose rule
  names the key `identity`. A line now passes when some loaded rule records
  every event it asks for, under any key. The loaded rule needs the same
  action and list, the same filters, the same path or `dir` field and the
  same permissions. For an `always` rule its syscalls must include the
  requirement's, so a loaded rule over more syscalls passes. A `never` rule
  needs the same syscalls. A rule that says `-S all` passes only against a
  rule over every syscall. A path rule with an arch and no `-S` asks for the
  syscall list `auditctl` loads it with, taken from `auditctl -l` on RHEL 10
  (audit 4.0.3) and RHEL 9 (audit 3.1.5). That list is trusted only on x86_64
  with those versions. Equivalent forms compare equal, for example
  `-C euid!=uid` and `-C uid!=euid`, `auid!=unset` and `auid!=-1`, and a user
  name and its number as the host's files resolve it. A rule that needs its
  own key sets the new optional `key_required: true`. A check line must name
  the full rule, not a partial pattern; 12 corpus checks were corrected to the
  rules their benchmarks and remediations load. The `/etc/sudoers.d` rule for
  RHEL 10 now uses `dir=/etc/sudoers.d`. Its earlier `path=/etc/sudoers.d/`
  form, with the trailing slash, is refused by the kernel, so that check could
  never pass. Rule order is still not checked: a `never` rule listed ahead of
  a covering rule suppresses its records, and the check does not see it.

- **A watch check is skipped when the listing cannot decide it, and
  remediate leaves those hosts unchanged.** `auditctl -l` prints a `path=`
  watch and a `dir=` rule on the same file or directory both as `-w`, and they
  record different events. A `dir=` rule on a directory covers the whole
  tree. On RHEL 10.2, a `dir=` rule on a regular file stopped recording once
  the file was replaced by rename, which is how `/etc/passwd` and
  `/etc/shadow` are updated. The test counted one record per operation:

  | operation | `dir=` | `path=` |
  |---|---|---|
  | write in place | 1 | 1 |
  | chmod | 1 | 1 |
  | chown | 1 | 1 |
  | replace by rename | 1 | 1 |
  | write after the replacement | 0 | 1 |

  So when such a line is loaded, the check now says it cannot tell, and a
  scan reports the rule `skipped` with a detail that says why. `remediate`
  does not apply those rules, because the host may already be compliant. Its
  record is the one a rule that does not apply to the platform gets: status
  `errored`, `HostUnchanged` true, nothing committed, and the engine never
  runs. The CLI row shows the rule as skipped. Where `remediate` used to
  record such a rule as already compliant (`committed`, `AlreadyCompliant`
  true), it now records `errored` with `AlreadyCompliant` false. On a host with every corpus audit rule loaded,
  10 rules move from pass to skipped: of the rules with an
  `audit_rule_exists` check, 56 of 66 still pass on RHEL 10.2, and 39 of 49
  on Rocky 9.8. The 10 are `audit-file-faillock`, `audit-file-lastlog`,
  `audit-file-opasswd`, `audit-file-passwd`, `audit-file-shadow`,
  `audit-logins`, `audit-mac-policy`, `audit-session`, `audit-sudo-log` and
  `audit-sudoers`. RHEL 8.10 has the same 10 such rules. On Ubuntu, 17 of the
  45 rules with an `audit_rule_exists` check have a line of this shape (the
  `audit-watch-*` and `audit-usergroup-*` rules, and `audit-file-lastlog`), so
  they are skipped when it is loaded; that is a count by rule shape, since no
  Ubuntu listing was measured. The record test ran on RHEL 10.2 only.

- The validator's W005 warning now fires only when a config_value check of
  /etc/selinux/config reads the SELinux mode (key SELINUX, or no key). It no
  longer fires for SELINUXTYPE, so the rule corpus validates with zero
  warnings. The selinux-policy-targeted rule now states that it checks the
  policy type configured for the next boot, not the loaded policy.

- kensa coverage --framework=nist_800_171 no longer reports any objective as
  unclassified. The 39 objectives of the security assessment, maintenance
  and media protection families now carry a feasibility tier: 36 are outside
  what a host scanner can evidence, 3.8.7 (removable media) and 3.8.8
  (ownerless portable storage) are assessable, and 3.7.5[a] (multifactor
  authentication for nonlocal maintenance) is assessable only when the host
  owns its accounts. 3.8.7 and 3.8.8 map to existing rules as partial, and
  no existing rule evidences 3.7.5[a], so the satisfied counts do not
  change. The local-accounts ceiling moves from 34 of 87 to 34 of 90
  assessable (partial 48 to 50, no-rule 5 to 6) with 230 boundary, and the
  directory-joined ceiling from 31 of 77 to 31 of 79 (partial 41 to 43)
  with 241 boundary.

- kensa rollback --start stops at the first rollback that fails, or is
  partial and not kept as files restored, leaves every older
  transaction in place, lists those as not attempted, and exits
  non-zero. A partial rollback used to exit zero. A partial rollback of
  audit_rule_set, sysctl_set, mount_option_set or kernel_module_disable
  with no step failed, on a transaction with nothing pending, that
  restored the files the change wrote is kept as "files restored;
  running state not reconciled": --start rolls back the older
  transactions, prints the next step, and exits non-zero, and no later
  rollback restores those files again. The text output of --info,
  --list --detail and kensa history shows it.

- Rollbacks recorded by earlier versions did not undo command_exec, grub
  or crypto subpolicy steps, even where kensa history shows the
  transaction rolled back. If you rolled back a session with such a rule
  using an earlier version, run kensa check on that host and remediate
  again or restore by hand where the result is not what you expect.

- A command a library service prints for the operator, such as the kensa
  recover or kensa rollback that clears a hold, now names the store with
  --db by its absolute path, quoted for a POSIX shell, so it runs against
  that store as printed from any directory. A relative store path, the
  default .kensa/results.db included, is resolved against the service's
  working directory. The kensa CLI names the store the same way when --db
  is given, and prints the plain command for its default store.

- A library rollback now also checks the Hostname and HostUUID in the
  HostConfig passed to Rollback or RollbackCheckedTarget, not only the
  host name and HostUUID the transaction recorded: an unfinished
  transaction recorded under that Hostname or with that HostUUID refuses
  the rollback before any change, naming the holder, even when the
  rolled-back transaction recorded another name or no HostUUID. This
  applies with Kensa's own engine; a custom Config.Engine receives only
  the record.
- With Kensa's own engine, a Transact or Remediate transaction and a
  library rollback that share a HostUUID no longer run at the same time,
  even under two host names: each waits for the other, and a Transact
  with WithNonBlocking returns ErrHostBusy. Before, the lock was keyed by host name alone, so
  they could interleave.
- Remediate now refuses before connecting, and runs nothing, when
  HostConfig.HostUUID is set and the configured Scanner does not
  implement ScannerWithTarget, since such a Scanner's transactions could
  not record the HostUUID. pkg/kensa's scanner implements it.

- Upcoming change: in the next minor release, `kensa remediate` will exit
  with a non-zero status when any rule fails, errors or is refused. Today
  most of those cases exit 0. The refusals for retained deadman work or an
  unfinished transaction on the host already exit 1, and so do some engine
  errors, such as another recovery being active or a canceled run. They
  are reported in the output and the result document; scripts that rely
  on exit 0 should read the result document instead.


### Removed

- usbguard-block-unauthorized is merged into usbguard-enabled. It ran the
  same check, that the usbguard service is active and enabled, once its
  STIG items moved to usbguard-policy-configured and pkg-usbguard-present.
  usbguard-enabled declares supersedes: [usbguard-block-unauthorized], so a
  rule set that still carries the old rule reports it skipped rather than
  checking twice. NIST 800-53 CM-7 and SI-3 remain covered by
  usbguard-enabled and usbguard-policy-configured.
  One behavior differs on a host without the usbguard package: the old rule
  failed there, while usbguard-enabled is skipped because it depends on
  pkg-usbguard-present, which still fails, so the host stays flagged.
  Results and transactions stored under the old ID stay in the log:
  history --rule still finds them, and such a transaction can still be
  rolled back by its ID. kensa info --rule usbguard-block-unauthorized now
  reports that the rule is not found, and a command that names the removed
  rule file with --rule no longer loads it.

### Fixed

- **A package rule no longer records a package state it could not read.**
  `package_present`, `package_absent`, `apt_present` and `apt_absent` read
  the package state from command output alone. A missing or unreadable
  rpm database read as an absent package and a missing `rpm` as an
  installed one; a missing `dpkg`, a dpkg database error and a held or
  partly installed package all read as absent. A name with a wildcard,
  such as `xorg-x11-server*`, was recorded as absent while `dnf` removed
  every match, so its rollback reported success and reinstalled nothing.
  A state is now recorded only for a definite answer for that exact name.
  Any other answer, and a name that is a pattern, a path or an option,
  ends the rule with an error before Kensa applies anything; on a host
  whose rpm database is missing, rpm itself, run as root, recreates an
  empty one at that query, as it did before. The recorded pre-state
  and rollback of earlier transactions are unchanged.
- **A rule whose prerequisite fails is no longer remediated.** During
  remediation, a rule that applies to the host now ends with an error,
  before any change, when a rule it `depends_on` did not pass, and an
  earlier pass is checked again after a possible host change. Rules
  outside the host's platform are skipped before this check. The CLI orders
  selected rules by dependency; a Go API caller must supply them in
  dependency order. A prerequisite that is not selected, or comes later in
  the caller's order, is not enforced.
- **`rsyslog-installed` no longer installs rsyslog.** It now applies to
  Ubuntu 22.04 and later as well as RHEL-family 8 and later, checks for
  the package, and refuses to install it when missing, because removing
  rsyslog alone cannot restore the dependencies and configuration its
  installation brings. Provision rsyslog before running the rules that
  depend on it. Rule authors can use `preinstalled_name` in place of
  `name` with `package_present` or `apt_present` for the same behavior.
- Manual rollback and resumed recovery now use the remaining write
  timeout to read the safety record after saving the result. Previously,
  canceling the request could interrupt that read and leave a completed
  restoration unconfirmed.
- **`kensa remediate` checks its outputs before it reaches the host, and a
  change it made stays in a rollback session when its result cannot be
  written.** An unknown `-o` format, a format with no remediation writer,
  a format that needs a path given none, and an `-o` destination that is a
  path written under `/dev`, `/proc` or `/sys` or a dangling link whose
  end is there, a directory, or an existing file or a new name that the
  kernel says the real user and group ids may not write exit 2 before the
  host is reached. They used to exit after the host had changed, and the
  change was not in any rollback session, so `kensa rollback --list` did
  not show it. A non-root account that may write only through a capability
  is refused. A result meant for stdout when the reader of stdout is
  already gone also exits 2 before the host is reached. Once a run returns
  a result, its rollback session is recorded before the summary, the `-o`
  files and the `--oscal` file are written; the streamed table's rows are
  written as the run goes. A write that fails after the host is reached,
  to `-o`, to `--oscal` or in the streamed table, exits non-zero and names
  the session. Such a failure can follow the check: opening a destination
  the check accepted can still fail, for an existing file under the
  system's protected-file rules or for a socket. An existing FIFO passes
  the check too, and with nothing reading it a result that fits in the
  pipe's buffer is lost while the run exits 0. A run stopped by a recover
  after a rule committed records its session, writes that rule's result
  and exits 1. When stdout has its own pipe, `kensa remediate` and
  `kensa rollback` are no longer ended by SIGPIPE when the reader of
  stdout goes away, and a stderr closed before they start no longer ends
  them. A stderr that shares the pipe with stdout, as in `2>&1 | head` or
  `|& tee`, or whose reader goes away after the command starts, can still
  end the command.

- **With an OpenSSH 8.0 client, such as RHEL 8.10's, connecting to a host
  no longer waits for the master's idle limit of the connection it
  starts.** This was measured with a key. A failed connect still reports
  ssh's error text.

- **On the direct SSH rollback path, an `audit_rule_set` rollback that kept
  `/etc/audit/audit.rules` or `audit.rules.prev` no longer lets
  `kensa rollback --start` continue.** On that path (no agent, as with
  `KENSA_NO_AGENT=1`) such a rollback restores the rule's drop-in but leaves
  a file other than as captured, for example after another reload of the
  audit rules since the change. It was recorded as "files restored, running
  state pending", and `--start` went on to roll back older transactions. It
  is now a partial that stops `--start` and `--txn` of older transactions. A
  partial of `audit_rule_set`, `sysctl_set`, `mount_option_set` or
  `kernel_module_disable` counts as files restored only when the handler
  reports it. An agent from an earlier release does not report it, so with an
  older agent every such partial stops `--start`. The rollback counts the two
  files as kept when, after it finished, they differ in any way from what was
  captured: content, absence, mode, owner or SELinux label. For a transaction
  remediated by a release that did not record them, it counts them as kept
  whenever it can read them. When the two kept files are the only state on
  disk such a rollback left, its partial names each with its full sha256 and
  the command
  `KENSA_NO_AGENT=1 kensa rollback --txn ID --host HOST --accept-kept-outputs=ID`.
  That command rolls the transaction back again and, if the rerun again ends
  with only those files kept, records its outcome as final, naming the files as
  the rerun left them, which may differ from the ones named before. Rollbacks
  of older transactions on the host then go on. The flag is refused in agent
  mode, and until the partial is accepted, an agent-mode rollback of that
  transaction (`--txn` or `--start`) is refused before any change, because the
  agent's rollback does not check those files; it names the direct SSH
  command. The text of `--info`, `--list --detail` and `kensa history` labels such
  a transaction with the files and their sha256, and `--start` lists it; the
  JSON output does not.

- **A rollback that does not complete now says what became of each step.**
  `kensa rollback --start` and `kensa rollback --txn` name each step the
  rollback tried to restore as `restored`, `partly restored`, `files
  restored, running state pending`, `not sent; nothing of its rollback
  reached the host`, `ran and did not restore`, or `completion unknown;
  whether it was restored is not known`. `kensa recover` names each step it
  did not restore in the same words, except a step whose completion was lost.
  A step any of whose commands Kensa
  refused before sending it is never reported as restored or partly
  restored, and records no runtime residue or kept outputs.
  A rollback handler that returns no result and no error is not reported as
  restored, so `kensa rollback --start` stops there. When several steps fail,
  the error that `--start` and `--txn` report names the worst of the steps
  that were neither restored nor partly restored, rather than the first.

- **Agent-mode remediation runs again on kernels without `pidfd_open`, such
  as RHEL 8 and Rocky 8.** If the agent's initial `pidfd_open` probe
  returns `ENOSYS`, the agent checks whether it can track commands as
  their child subreaper. It refuses this mode if the SIGCHLD setting
  allows the kernel to reap its children automatically. If the probe
  returns another error, the agent refuses to admit rule changes and
  names the cause and `KENSA_NO_AGENT=1`. The target marker, agent
  installation and capture may already have run.
  In fallback mode, the agent attempts one stderr notice per session,
  `kensa agent: process ownership: subreaper fallback (...)`. The notice
  can be lost if stderr is full or the agent cannot reopen an inherited
  pipe or terminal, even when the original descriptor is writable.
  Silence does not identify the mode.
  The agent requests a stop through the command’s process handle. It signals
  descendants only while they are its own unreaped children and their
  start times match its records.
  On RHEL 8.10 and Rocky 8.10 with kernel 4.18, we tested
  `kernel-dmesg-restrict` twice per host. Agent mode changed the runtime
  value from 0 to 1. In all four runs, `kensa rollback --start` restored
  the runtime value to 0. On each host it removed a file created by the
  rule in one run and restored an existing file byte for byte in the other.

- **Agent mode repeats the child scan after every reap.** When the
  agent collects an exited child, it scans again. It repeats the scan
  until a scan finds no children.

- **A remediation whose captured pre-state holds text that is not valid
  UTF-8 is refused before any change.** The transaction log cannot store such
  text byte for byte, so a later `kensa rollback` wrote altered bytes and
  reported success. Transactions recorded by earlier versions are not
  checked. The refusal names the step, the mechanism and the captured field.
  In agent mode the agent reports this pre-state refusal and keeps running.
  `apt_present` and `apt_absent` no longer record an installed package as not
  installed when its `dpkg -l` line holds such text. The shell check that
  refuses replacing a file carrying extended attributes now also sees an
  attribute whose name is not valid UTF-8.

- **For an `audit_rule_set` rule that is not `persist_only`, a direct-SSH
  rollback no longer reports success unless `/etc/audit/audit.rules` and
  `audit.rules.prev` read back as they were before the remediation.** The
  change applies on every host; it was tested live on Rocky Linux 8.10 and
  9.8, with SELinux enforcing, and on Ubuntu 26.04. The rollback never
  writes the content, owner or group of
  `audit.rules`. It gives back the mode and SELinux label of `audit.rules`
  when the value just before the rollback's reload is the captured one, or
  is the value that reload set when it installed new rules; otherwise it
  keeps that value and reports a partial restore. It gives back the bytes of
  an `audit.rules.prev` that existed before when, just before the reload,
  that file holds what capture recorded for it or for `audit.rules` and, if
  the reload installed new rules, `augenrules --check` had found
  `audit.rules` to be what `rules.d` compiles to. Otherwise it leaves the
  file as the reload wrote it and reports a partial restore: a hand edit
  made to `audit.rules` after the remediation is kept there, and bytes that
  something else had put in `audit.rules.prev` are lost when the reload
  installs new rules. It does not change the mode, owner or SELinux label of
  an `audit.rules.prev` that existed before; a change to them is kept and
  reported. It removes an `audit.rules.prev` that did not exist before when,
  just before the reload, the file is absent or holds what capture recorded
  for `audit.rules`, under the same `augenrules --check` condition, whatever
  its mode, owner or label. The remediation now records both files first,
  and is refused before any change when it cannot read them or, with SELinux
  active, cannot read their SELinux label as a context. The rollback is
  clean only when it kept nothing and a read-back finds both files with the
  bytes, mode, owner and label they had at capture; otherwise it reports a
  partial restore that names the difference. A rule with more than one
  `audit_rule_set` step, and `kensa rollback --start` of a session with two
  or more direct-SSH `audit_rule_set` transactions, which it rolls back
  newest first, now report a partial restore for each of those rollbacks. A
  shell-path rollback of an `audit_rule_set` transaction that an earlier
  release recorded, for a rule that is not `persist_only`, now reports a
  partial restore, because that release did not record these files.

- **`kensa recover`, `kensa rollback` and `api.Kensa.RollbackCheckedTarget`
  no longer write one machine's captured state onto another machine reached
  under the same host name, when Kensa can tell the two apart.** Unmarked
  clones of one image cannot be told apart (see Accepting a refusal below).
  A stored transaction named its target by host
  name only, so a recovery or rollback that reached a different machine under
  that name wrote the first machine's pre-change state onto it and reported
  success. `api.Kensa.Rollback`, and so `pkg/kensa.Service.Rollback`, still
  checks no identity. Now:
  - **What is recorded.** Before a transaction's journal entry is written,
    Kensa reads the target over the transaction's own connection and records
    a UUID it writes once to `/var/lib/kensa/instance-id`, the machine-id,
    and a digest of the SSH host public keys. Host keys and machine-id alone
    do not identify a machine: images and clones bake both in. Writing the
    marker is the one change this makes on the target. It happens after a
    read-only admission check and before the final one, which runs under the
    store's write lock, so a first transaction refused there can leave the
    marker and `/var/lib/kensa` behind. In agent-mode `kensa remediate` the
    identity is read over the transaction's connection, and the agent's own
    connection, which captures and applies, is bound to that machine before
    the agent is copied (see Agent mode below).
  - **What is checked.** `kensa recover`, `kensa rollback --txn` and
    `--start`, and engine recovery read the identity again before any
    restoration; the read writes nothing. A different marker or machine-id, or a recorded
    marker that is now missing, is refused with no override. A transaction
    recorded without an identity, rotated host keys, or a recorded
    machine-id or host-key digest that cannot be read now is refused with a
    token. An instance marker this account cannot read, and a target that
    answers without an identity for a transaction that recorded one, are
    refused with no token. A refusal restores nothing and records nothing,
    apart from the gate clearance described below; a refusal after an
    accepted token wrote the marker leaves that marker. An interrupted entry
    stays open.
  - **Accepting a refusal.** `--accept-target TOKEN`, on `kensa recover
    --txn` and `kensa rollback --txn`, accepts that one observation for that
    one transaction. The refusal prints the exact command with the
    non-secret connection flags you gave, never a password. A printed
    `kensa recover` command repeats `--acknowledge-quiescence` only for an
    entry it applies to (unknown quiescence or recorded deadman legs). When
    the run did not acknowledge, the output says which entry's command
    recovery refuses without it, once quiescence is confirmed. An entry
    restored now whose recorded legs are its only flag needs none: recovery
    cancels its legs first. A token printed
    for another transaction, or before the target's identity changed, does
    not match. A token confirms an observation, and cannot tell apart two
    machines that answer identically, such as unmarked clones of one image.
    Confirm the machine before you accept.
  - **Accepting in agent mode on a machine without the marker.** `kensa
    recover --txn` and `kensa rollback --txn` first check the refusals the
    store decides for that transaction, against the machine as it will read
    once marked, and refuse before writing if any applies; a few rollback
    refusals are decided after the write. They then write Kensa's instance
    marker, read it back, and bind the agent to the marked machine. `kensa
    recover` writes it over the connection it restores over. `kensa
    rollback` writes it over the connection that ran the first identity
    check; the rollback's own connection must then show that marker, or the
    token computed over the marked machine refuses it. A failure after the
    write leaves the marker, and the error names the machine that was
    marked. A machine that cannot hold the marker is bound by machine-id and
    a complete SSH host-key digest instead, which cannot tell apart clones
    that share both. With `KENSA_NO_AGENT=1` this write does not happen.
  - **Agent mode.** `kensa recover` and `kensa rollback` open a second SSH
    connection for the agent. Before the agent is copied or started, they
    read the identity over that connection and refuse unless it reaches the
    machine whose identity was checked, naming both. `kensa remediate` reads
    it, before the agent is copied, over a separate connection, writing the
    instance marker first when there is none, and over the agent's
    connection, and refuses unless both reach one machine and new work is
    admitted on the host; the refusal stops the whole run,
    rules that already pass included. Each remediation transaction must then
    reach that machine at PREPARE, or it is refused before any change.
    Recovery in agent mode refuses an entry it would restore when the agent
    was not started, instead of restoring through the shell handlers.
  - **A replaced machine.** An unfinished transaction on a host name refuses
    new work under that name. When the machine now behind the name is
    refused as a different machine, `kensa recover --host H --txn ID
    --acknowledge-quiescence`, without `--accept-target`, records a gate
    clearance for that machine. It
    writes Kensa's marker there first if the machine has none. It restores,
    cancels and resolves nothing. The transaction stays refused on that
    machine, with its flags and pending steps unchanged. New work under the
    name is then admitted only on the cleared machine, after a read of its
    identity. An acknowledgment on the machine the transaction recorded
    drops the clearance.
  - **Known limit.** A run whose own rollback left steps pending keeps its
    host name refused on a replacement machine, and acknowledging does not
    clear it. The gate is per host name: the replacement reached under
    another configured name or address is not held by it, while work under
    the old name and rollback of that transaction stay refused there.
    Otherwise only an edit of the store removes it, and that is not
    supported.

- **A detection read or check command that got no answer is no longer read
  as one.**
  - **A failed capability probe or OS read stops the run.** Before, a
    capability probe that failed at the transport (a Go error) read as the
    capability being absent, which skipped the rules gated on it or
    selected another implementation. A failed `/etc/os-release` read (a
    transport error or any nonzero exit) gave no OS, which turned platform
    gating off: `check` judged rules for other platforms and `remediate`
    applied them. Now a scan (`kensa check`, `scan.Runner`, `pkg/kensa` and
    `api.Kensa.Scan`) reports every rule ERROR with the cause and runs no
    check, and `remediate` refuses before any rule is checked or changed,
    with an error that says so. In agent mode, `remediate` installs or
    reuses the agent and starts it before it reads the capabilities and the
    OS, so the agent is already on the host when it refuses. The os-release
    read now tests for the file first: a host without `/etc/os-release` (a
    link to nothing counts as without one), or whose file has no `ID` line,
    is still checked with no platform gate, as before. Over the SSH
    transport, an os-release read that ssh reports as exit 255 is now
    refused this way. A probe or
    os-release read for which the transport returns neither a result nor an
    error is an error; before, it panicked. Detection now returns a probe's
    transport error, so `kensa detect` exits 1 instead of reporting the
    capability absent; a probe that runs and exits nonzero still reports
    it absent.
  - **Check evidence no longer records an answer it did not get.** For a
    command whose transport call returned an error, check evidence recorded
    exit 0 with empty output, or the exit code of a result returned with
    the error. It now records `exit_code` -1 and a `stderr` that begins
    `kensa: the transport returned no result: ` followed by the error and
    any stderr that came back with it; stdout that came back is kept. That
    prefix, not -1 alone, marks the case: a command killed by a signal can
    also report -1. A check whose transport call returns neither a result
    nor an error now reports an error; before, it panicked.
  - **No-answer handling at the pre-check, composite checks and the
    re-check.** A remediate pre-check whose error wraps Kensa's internal
    no-answer error applies nothing for the rule: ERROR, `errored` with the
    host unchanged, and no transaction runs for it, even when another child
    of a composite check is ambiguous. A composite check with such a child
    reports the error even when another child failed cleanly. A post-apply
    re-check with such an error does not commit: the inline rollback runs,
    and a deadman with a durable leg is kept, not canceled, with completion
    recorded unknown, so the transaction ends `rollback_failed`. An inert
    arm, which has no durable leg, is canceled; the status then follows the
    inline rollback: `rolled_back` when it is clean and no step that cannot
    be captured is left applied, `partially_applied` over such a step, which
    has nothing to roll back, and `rollback_failed` when the rollback fails.
    A transport call that returns neither a result nor an error is read as
    that error in all three places; before, the check panicked. The SSH
    transport returns the error for every command it runs without an
    answer, for example an `ssh` exit of 255 or `ssh` ended by a signal
    (see "An SSH exit of 255 is a lost connection, not a command result"
    below). Any other re-check error still commits the change
    unverified, and any other pre-check error still applies the rule.
  - **Compatibility.** Scans through `scan.Runner`, `pkg/kensa` and
    `api.Kensa` now return a result with every rule ERROR, and remediation
    an error, where they continued before; evidence `exit_code` gains the
    value -1 for a command with no result.

- **No direct connection when the SSH control connection is lost.** Every
  command over the SSH transport's control master, `scp` uploads and
  downloads, closing the master and the agent session included, now passes
  `ControlMaster=no` and a `ProxyCommand` that always fails, instead of
  opening a fresh connection that resolves the address again and can reach
  another machine. The client falls back to that `ProxyCommand` when the
  master's socket is gone, stale or not a master, when the master has
  expired, and when a live master refuses a new session (sshd's
  `MaxSessions` limit); a session the master accepts never runs it. Its
  message names those causes, and the command then fails (`ssh` exits 255).
  Options on the command line take precedence over `ssh_config`, so an
  `ssh_config` with `ControlMaster yes` or `auto`, a `ProxyJump` or a
  `ProxyCommand` does not reopen a connection either. The agent session's
  fallback used to connect without Kensa's own port, identity and host-key
  options (`ssh_config` still applied). This covers Kensa's own SSH
  transport; the `api.Transport` documentation now says an embedder's
  transport must not open a new connection to the host's name or address
  after its connection is lost during a transaction, a checked rollback or a
  recovery, so that every command reaches the machine the first one
  reached, and must return a Go error for a call that did not run or whose
  answer was lost, because Kensa reads a returned
  `CommandResult` as the remote command's own answer.

- **An SSH exit of 255 is a lost connection, not a command result.** The
  SSH transport's `Run` now returns an `ssh` exit of 255, or `ssh` ended by
  a signal, as an error (`ErrConnectionLost`) with no result, and a
  transaction step's completion is unknown. A missing SSH client result
  also reports an error. A closed transport or a startup failure means
  the command was never sent. A missing status after startup leaves
  completion unknown. Before, `Run` returned an `ssh` exit of 255 as the
  command's result, so a check could read that exit code, or the empty
  output, as the host's answer. A check over a lost connection now reports
  ERROR instead. In the tests, after the master is lost, `service_state`,
  `dpkg_absent`, `package_absent`, `kernel_module_state`, `file_absent` and
  `systemd_target` (with `not_expected`) checks each report ERROR, and
  `remediate` records none of those rules as already compliant and applies
  nothing for them, as the entry above describes. A
  remote command that itself exits 255, or that a signal ends (ssh then
  exits 255), is reported the same way, failing closed, so some verdicts
  change. Two commands are known to:
  - `sysctl -n` of a key the kernel does not have. Measured on distribution
    builds: it exits 255 on Rocky Linux 8 (procps-ng 3.3.15-14.el8) and
    Ubuntu 22.04 (procps 2:3.3.17-6ubuntu2.1), so a `sysctl_value` check of
    an absent key reports ERROR there. It exits 1, which is not read as a
    lost connection, on Rocky Linux 9 (3.3.17-15.el9), Rocky Linux 10
    (4.0.4-13.el10) and Ubuntu 24.04 (2:4.0.4-4ubuntu3.3).
  - `auditctl -l` run without `CAP_AUDIT_CONTROL`, as in many containers,
    exits 255, so `audit_rule_exists` rules go from SKIP to ERROR there.
    Measured in containers without that capability: 49 rules on Rocky Linux
    9, 66 on Rocky Linux 10 and 45 on Ubuntu 24.04, which together are all
    109 rules that use `audit_rule_exists`; no other rule's verdict changed
    in those scans.

- **SSH master connections stay up four hours with no command and send
  keepalives.** The master's `ControlPersist` is now 14400 seconds, where it
  was 600; a master that does expire mid-run makes the next command fail as
  a lost connection. Kensa does not end its masters when it is interrupted:
  after Ctrl-C or SIGTERM, or a crash, each master the run opened stays
  logged in to the host, idle, for up to four hours after its last command,
  where it was ten minutes. End one sooner with
  `ssh -O exit -S <socket> <host>` or by ending its `ssh` process.
  The master now also sends keepalives (`ServerAliveInterval=60`,
  `ServerAliveCountMax=3`), so a connection a firewall or NAT device drops
  silently fails as a lost connection within about three to four minutes
  instead of hanging; the same applies to any loss of reachability that
  long. Its `LogLevel` is pinned to `ERROR`.

- **`remediate` no longer warns that a rule it never ran could not be
  attached to the run's session.** A rule the runner refused before the
  engine ran has no stored transaction, so grouping the run printed
  `warn: attach <id> to session: ... no transaction with id` for each one,
  then, once,
  `warn: record rollback session: N transaction(s) could not be attached to the rollback session`. Every rule the runner refused before the engine ran, for
  example by the platform gate or because its pre-check got no answer, is
  now passed over. A transaction the store holds is still attached, and a
  missing transaction the engine ran or refused is still reported.

- **Each SSH connection has its own control socket.** The socket was named
  for the user, host, port and process, so two connections to one host from
  one process, such as two `pkg/kensa` calls at once, shared a master and
  the first to close ended the other's, and a later run could adopt a master
  a crashed run left at the same path. Each connection's socket now lives in
  a directory of its own, mode 0700, with a short random name under
  `$TMPDIR` (for example `/tmp/kensa-1a2b3c4d/m-agent`), and an existing
  entry at the path is refused, never used or removed. The path is checked
  against Kensa's limit of 90 bytes before `ssh` runs, and a longer
  one is refused with a message that names the limit; set `TMPDIR` to a
  shorter directory if you see it. After `ssh` starts the master, Kensa asks
  it for its pid (`ssh -O check`) and refuses unless that process carries a
  random mark this connection put on the master's command line, in an option
  that runs nothing
  (`-o PermitLocalCommand=no -o LocalCommand=#kensa-connect-...`), and the
  master's own options. Only when the master answering at its socket carries
  the mark does a refusal ask it to exit and remove the socket. In every
  other case (another process took the path, whether `ssh` reports it or
  `LogLevel QUIET` hides it; `ssh` failed to connect with no master of its
  own answering; no master answers; its pid cannot be read) Kensa, after at
  most one read-only `ssh -O check`, sends nothing further through the
  socket and leaves it, and any process without the mark, alone. Every
  refusal after SSH starts tries to end processes bearing the mark.
  Closing the transport checks socket and directory identity before
  removal. The master binds through a temporary directory alias that
  Kensa disables after startup. This prevents a delayed master exit from
  unlinking a replacement at the public socket path. Interrupted runs or
  failed cleanup can leave a master, socket or directory behind. Direct
  transport callers should check the error from `Close`.

  The controller now requires `/proc` access to its own processes and
  `pidfd_send_signal` support for process directory descriptors. Kensa
  refuses the connection before starting SSH if the checks fail, with
  `ssh: cannot safely end a master by process descriptor:` followed by the
  cause. A kernel without `pidfd_send_signal` is refused this way. Both
  transport modes use these checks. The target kernel can differ from
  the controller kernel. A RHEL 8.10 controller (kernel 4.18.0-553,
  OpenSSH 8.0p1) passes the checks and connects. Agent mode from a RHEL 8
  controller has not been measured yet.

- **Errors that carry `ssh`, `sshpass` or `scp` output hide the
  passwords.** The SSH transport replaced the SSH password with `***` only
  in the error of a failed connect. Every error it builds from that output
  (each refused connection, the sudo check, a lost connection, and a failed
  upload or download) now shows `***` for the SSH password and the sudo
  password, and for the first bytes of either where the output ends partway
  through it.

- **`Kensa.Remediate` transactions now carry their host and fleet, so
  `kensa recover --host` finds an interrupted one; `Service.RemediateWithProgress`
  transactions now also carry the fleet.** The scanner `pkg/kensa` wires into `api.Kensa`
  had no host, so each transaction's record, crash-recovery journal entry,
  events, signed envelope and engine lock key carried an empty host, and the
  record and envelope, the only places with a fleet field, carried an empty
  fleet. This is the path for every embedder that calls `Kensa.Remediate`,
  and for `kensa remediate` with `-o` or a `--format` other than text or
  table. A remediation interrupted
  there left a journal entry that `kensa recover --host` never found, and
  every host remediated through one `api.Kensa` shared one lock, so they ran
  one at a time. The shipped scanner now stamps `HostConfig.Hostname` and
  `HostConfig.FleetID` on each transaction before anything is persisted, on
  the plain and the capability-override paths. The host reaches the record,
  journal entry, events, envelope and lock key, so hosts lock separately; the
  fleet reaches the record and envelope. A scanner built for one host and
  asked to remediate another refuses before sending any command; no in-tree
  caller builds one. Two other paths had the same gap. `api.Kensa.Execute`
  ran a plan whose host is always empty from `Kensa.Plan`, and recorded no
  fleet; it now fills an empty plan host and fleet from the host it
  connected, on its own copy, so the caller's plan is unchanged. The plan
  JSON from `kensa plan --format json` gains a `FleetID` key, empty like
  `HostID`. `pkg/kensa.Service.RemediateWithProgress`, the path for `kensa remediate`
  with streamed text output, recorded the host but not the fleet; it now also
  records the fleet an embedder sets on `HostConfig`. The `kensa` CLI sets no
  fleet, so records it writes keep an empty fleet.
  - **Limit, recovered transactions lose their fleet.** The crash-recovery
    journal entry carries no fleet, so a transaction that recovery restores
    is recorded with an empty fleet, and a log query by fleet does not
    return it. Its host is kept.
  - **Limit, `api.Kensa.Execute`.** Execute writes no recovery journal
    entry, takes no per-host lock and no recover fence, so an interrupted
    Execute is not found by recover, whatever its host. The host and fleet
    are now recorded on the transaction. A host the caller set on the plan
    is kept, even when it differs from the connected host, while an empty
    fleet is filled from the connected host, so such a record names the
    caller's host with the connected host's fleet.
  - **Limit, host identity is the hostname as given (closed later in this
    release, see above).** This fix alone records the host as
    `HostConfig.Hostname`, without the port or user, and with it alone
    `kensa recover --host H` does not check that the machine it reaches
    through `H` and `--port` is the one the entry was written on. The
    target-identity check in this release now refuses that case when Kensa
    can tell the machines apart; the rest of this bullet describes the
    behavior without it, which `api.Kensa.Rollback` keeps. Two machines reached
    through one name, for example behind one address on different forwarded
    ports, share their entries. A recovery pointed at the wrong one
    overwrites it with the other machine's pre-state, records and signs the
    transaction as recovered (or `rollback_failed` if a rollback step
    fails), and closes the journal entry; the interrupted machine stays
    changed, and `kensa recover` can no longer reach it. When it records
    `recovered`, the misdirected recovery reports the host unchanged, and
    its signed envelope says the post-state matches the pre-state. `kensa rollback --txn` for that
    transaction, pointed at the interrupted machine, also reports success
    with the host unchanged while that machine stays changed. This
    fix exposes entries from `Kensa.Remediate` and from `kensa remediate`
    with `-o` or a non-text format to that outcome; before it they carried
    no host and recovery never reached them. Entries from `kensa remediate`
    with streamed text output and from `Kensa.Transact` already carried the
    hostname and already had this exposure.
  - **Limit, entries written before this fix.** Journal entries and records
    already written with an empty host are not repaired. `kensa recover`
    requires `--host`, so it still cannot reach an open entry with an empty
    host, and no `kensa` command lists such entries. They are the rows of the
    store's `recover_journal` table with an empty `host_id` and no matching
    row in `transactions`.
  - **Limit, a scanner that does not implement `api.ScannerWithTarget`.**
    `Kensa.Remediate` cannot pass it the host, so its transactions carry
    whatever host it sets itself. Custom `ScannerBackend` implementations
    have not been assessed.
  - **Compatibility.** This is a bug fix, not a breaking change: it makes
    `Kensa.Remediate` meet contracts already documented, that
    `HostConfig.FleetID` reaches the transaction log and that the engine
    locks per host, and makes `Kensa.Execute` meet the first of them.
    `Kensa.Remediate` now persists the host and fleet and takes a per-host
    lock for each transaction; `Kensa.Execute` now persists the host and
    fleet and still takes no lock (see the Execute limit). OpenWatch builds its service with
    `pkg/kensa.DefaultWithTransportFactory`, so it gets the fix with no code
    change. Its remediation records, envelopes, journal entries and events
    now carry the host instead of an empty string, and its records and
    envelopes carry the fleet it sets. Remediations of different hosts
    through one service can now run in parallel. The lock is keyed on the
    hostname as given, so two names for one machine, such as a hostname and
    its IP address, take separate locks and can remediate it at the same
    time, as `Kensa.Transact` already allowed. A `Kensa.Remediate` and a
    `Kensa.Transact` for the same host now take the same per-host lock, so
    a `Kensa.Transact` called with `WithNonBlocking` can now get
    `ErrHostBusy` while a transaction of a `Remediate` of that host holds
    it. A recovered
    transaction is recorded with an empty `FleetID` (see the first limit),
    so an embedder that keeps a per-host identifier in `FleetID`, as
    OpenWatch does, keeps only the hostname or address on that record.
    `Kensa.Execute` now records the connected host and fleet when the plan
    has none.

- **`audit_rule_exists` no longer passes on a loaded rule that repeats a
  field.** The kernel requires every field of a rule to match. The check kept
  one `arch`, `perm` and `path` or `dir` value per rule, so a loaded rule
  with `-F arch=b32 -F arch=b64`, which matches no event, passed a b64
  requirement. On RHEL 10.2 the kernel also ANDs a repeated `perm`: a rule
  with `-F perm=r -F perm=w` recorded neither a read nor a write. A rule
  that repeats one of those fields, or the action or list, now reads as
  ambiguous when its other fields match, and as a miss when they do not. No
  shipped rule repeats one.
- **A check made of several checks keeps every child's error.** It kept only
  the first. A plain error ahead of an audit check that could not decide
  hid that check's result, and remediate went on to change a host that might
  already be compliant. Remediate now skips the rule when any child is
  undecided and none fails, at any position. A child that fails still decides
  the rule. A scan reports the rule as skipped only when every child is
  undecided, and as an error when another child erred.

- **Rolling back `audit_rule_set` gives an existing rule file's content
  back byte for byte.** Rollback took out the rule's lines and deleted the
  file when no rule line was left. So it deleted an operator's file that held
  only comments or nothing. It also normalized the trailing newline of any
  file it kept. Now, when the file is as remediate left it, rollback writes
  back the bytes captured before the change. It removes the file only if
  Kensa created it. When lines were appended afterward, for example by
  another rule, it writes back the captured bytes followed by those lines.
  Both transports. Only content is restored. In agent mode, writing the file
  still sets mode 0640 and a new inode, on remediate and on rollback. Two
  limits apply when transactions on one file roll back out of the order they
  were applied. A file with no trailing newline gains one. An existing file
  that held only Kensa's header, left by an earlier change, is removed.

- **Rolling back a staged audit rule after a reboot no longer reports a clean
  restore while the rule is still loaded.** On a host whose audit
  configuration is immutable, `audit_rule_set` writes the rule file and loads
  nothing; the rule takes effect at the next boot. If the host rebooted before
  the rollback, the rollback removes the file, but the running kernel keeps
  the rule until the next boot, so the result is a partial restore. In agent
  mode the rollback compared the rule as Kensa would build it with the rule as
  `auditctl` built it at boot. Take a path or `dir` rule with an arch, a perm
  filter and no `-S`. `auditctl` loads it with the perm's syscall list, so the
  two did not match, and the rollback reported a clean restore. The tests
  model the boot load from captured `auditctl -l` output: 206 loads of 103
  rule lines on two audit versions. On the old code all 74 loads of that shape
  read as not loaded, and so did 4 of the 28 that also name `-S`. No shipped
  rule has that shape. On RHEL 10.2, 134 of the 135 distinct shipped rule
  lines load with the same wire either way, and the one left is refused there.
  The read-error, control-line and `persist_only` fixes below do apply to
  shipped rules. The same compare decided a rollback on a mutable host that
  rebooted after remediate, where it also missed the reloaded rule. Both
  rollbacks now render the loaded rules and compare each by kernel rule
  identity, the same comparison the duplicate guard uses. A rule that is
  loaded, or may be, is a partial restore. So is any read the result depends
  on that fails. That covers the rule listing and the host facts the
  comparison needs. It also covers `auditctl -l` over SSH, which before this
  change read as "not loaded". A staged `-e 2` that took effect at boot is a
  partial restore too. So is a staged control line, such as `-b 8192`, that no
  rule listing can show, and a rule line that carries one after the rule. In
  agent mode the listing keeps each field's operator, so a rule written
  `arch!=` is no longer read as `arch=`; a `path`, `dir`, `key` or `perm`
  field written with other than `=` counts as possibly loaded, since no
  listing shows that operator. No shipped rule uses those operators. A
  committed rollback over SSH now checks `auditctl -l` for the rule.
  `augenrules --load` removes a rule only when the compiled rules start with
  `-D`. The stock RHEL 10 rules do. A `persist_only` rollback over SSH no
  longer runs `augenrules --load`. On a mutable host that load put every
  rules.d file in the kernel, although the remediation loaded nothing. A
  transaction recorded by an earlier version gets the same treatment when its
  rule file line is a control line such as `-e 2`. A rule that a reboot
  reloaded on a mutable host is reported, not removed: the loaded copy may be
  an operator's rule. These changes can report a partial restore of a host
  that is clean. They do not report a clean restore of a host that is not.

- **`audit_rule_set` compares rules the way the kernel does before it writes
  one.** The handler refuses to write a rule that would duplicate one already
  in a `rules.d` file, because a duplicate aborts the audit load at the next
  reboot. It missed real duplicates: a rule written `euid=root` beside one
  written `euid=0`, or `-EACCES` beside `-13`, or `x86_64` beside `b64`. The
  kernel treats each of these as one rule. It also refused rules that were not
  duplicates, such as the same rule under another key, which the kernel loads
  twice. It now builds each line as `auditctl` will on that host: names
  resolve through the host's files, syscall names through `ausyscall`, arch
  and errno names for the machine, and a `-w` takes its type from the path.
  Field, syscall and action names compare without regard to case, `loginuid`
  is `auid`, and numbers compare as the 32-bit values the kernel stores. It
  compares the lines one rule adds with each other too. It reads the files
  `augenrules` loads, each `*.rules` file in `rules.d`, through a symlink as
  well. It refuses a pair it cannot show to be different, and it refuses when
  it cannot read the drop-in, the `rules.d` files or the host facts, where
  before it wrote the rule. A `rules.d` line written with a flag against its
  argument, such as `-w/etc/passwd`, is now compared too. The comparison was
  checked against every rule pair loaded on RHEL 10.2 and Rocky 9.8, which
  give the same results. The shell rollback of a staged rule still uses the
  earlier comparison to report whether the rule is loaded after a reboot. On
  an arm64 host the guard refuses the corpus rules that name 64-bit syscalls
  arm64 does not have (`chmod`, `chown`, `lchown`, `rename`, `rmdir`,
  `unlink`), and rules that share a key and filters with them, because their
  syscall numbers cannot be resolved there. arm64 was not measured.

- **A check made of several checks fails when one of them fails.** Before,
  the first part that returned an error decided the result, even when another
  part had failed, so such a rule was reported as an error rather than a
  fail. The proven failure now decides it, and the error is reported only
  when no part failed.

- **A host without `modprobe` no longer passes the module checks.** The
  `kernel_module_state` check with `state: disabled` passed when the output of
  `modprobe -n --show-depends` contained "not found". A shell prints the same
  words when it cannot find `modprobe`, so every module passed on such a host.
  The check now reports an error when `modprobe` cannot run (exit 126 or 127).
  It counts a module as absent only when `modprobe` itself says so and exits
  non-zero. Eight rules use this check, `kmod-disable-atm`, `-bluetooth`,
  `-can`, `-dccp`, `-firewire`, `-rds`, `-sctp` and `-tipc`.

- **Library callers get the variable type check.** v0.10.0 said variable
  values are checked against a declared type before a host is contacted, but
  only the CLI did so. `pkg/kensa.LoadRules(dir, nil, vars)` accepted
  `pam_faillock_deny = three` and returned the full corpus. `LoadRules` and
  `LoadRulesFS` now check every value in `vars` by the rules `--var` uses and
  fail with the variable named. The new `kensa.CheckVarValue(name, raw)` runs
  the same check on one value.

- **Ubuntu framework labels name the release.** `pkg/kensa.FrameworkFromID`
  labeled the four Ubuntu framework ids with the raw key, for example
  "CIS (ubuntu22)". It now returns "CIS (Ubuntu 22.04)" and
  "STIG (Ubuntu 24.04)", in the same way it returns "CIS (RHEL 9)". The
  `Version` field still holds the raw key.

- Four pairs of audit rules that wrote the same audit line to two different
  drop-ins now share one: audit-execve writes to 50-privileged.rules with
  audit-privileged-commands, and audit-priv-chacl, audit-priv-chcon and
  audit-priv-setfacl write to 50-perm_chng.rules with their audit-cmd pairs.
  On a mutable audit configuration nothing changes in practice: the second
  rule of a pair re-checks as already compliant. The difference shows on an
  immutable configuration (-e 2, as on STIG hosts), or whenever the second
  rule's check fails while its pair's line is already on disk. There the
  duplicate guard used to refuse the second rule, because loading the line
  twice aborts the audit load at boot; now the rule is written into the
  shared drop-in. Checks, references and rule IDs are unchanged. A host
  remediated under one of the old drop-ins keeps it. If a moved rule must
  remediate there again, the guard now refuses it, where before it was a
  no-op, so on such a host the moved rule fails closed.

- The RHEL 8 and RHEL 9 STIG items for blocking unauthorized peripherals
  (V-230524, V-258038) were cited by usbguard-block-unauthorized, which
  checks only that the usbguard service is active and enabled. They are now
  cited by usbguard-policy-configured, which runs the STIG's own check
  (usbguard list-rules must return a rule) and now applies from RHEL 8.
  This is a verdict change: a host with the usbguard service on and no
  policy configured used to pass both items and now fails them. The RHEL 10
  package item (V-280962) moves from usbguard-block-unauthorized to
  pkg-usbguard-present.

- audit-xattr-changes now checks and writes all four audit lines that the
  RHEL 8, 9 and 10 STIG items for the xattr syscalls (V-230413, V-258179,
  V-281117) require: b32 and b64, each for auid>=1000 and for auid=0. On
  RHEL it checked only the b64 auid>=1000 line. This is a verdict change:
  a RHEL host with only that line used to pass all three items and now
  fails them. The rule now has one implementation, which writes the four
  lines to 50-xattr.rules, the drop-in earlier releases used on RHEL, and
  keeps the existing line's exact text. Remediating a RHEL host fixed by
  an earlier release therefore adds the three missing lines with no manual
  step. Ubuntu verdicts do not change, since the four lines were already
  checked there; a remediation now writes them to 50-xattr.rules. An
  Ubuntu host that already holds them in 50-syscall-perm-mod-setxattr.rules
  passes, and if it must remediate again, the duplicate guard refuses
  rather than load a rule twice. A host remediated with an unreleased
  development build, which wrote the b64 line to
  50-syscall-perm-mod-setxattr.rules, may see the same fail-closed refusal.

- In agent mode, remediating an audit rule with several lines failed with
  "rule exists" when one of its lines was already loaded, for example on a
  host where an earlier release loaded one of the four xattr lines. The
  lines loaded before the failure stayed in the kernel, so a failed
  remediation left the host changed. audit_rule_set now loads only the
  lines that are not already loaded and refuses, before loading anything,
  if any of this rule's lines were loaded or unloaded since the pre-state
  was captured. When a load fails partway, it unloads the lines it loaded
  and confirms that by reading the rule list back; if it cannot, the
  failure names each rule that may still be loaded. When writing the
  drop-in fails after the new content reached the disk, it restores the
  drop-in, including for a rule staged for the next boot on an immutable
  audit configuration or a persist_only directive such as -e 2, so a
  failed remediation no longer leaves that line to load at boot. A write
  that failed before reaching the disk leaves the drop-in untouched.

- kensa rollback --start now undoes a session's transactions newest
  first. Before, it undid them oldest first, so two rules that changed
  the same file could leave it in the state between the two changes
  while reporting success; for example pam-faillock-fail-interval
  followed by pam-faillock-silent left fail_interval in
  /etc/security/faillock.conf. A session recorded before this release
  whose order cannot be established is refused before any change, and
  the output names what the order was taken from.

- kensa rollback, with --start or --txn, now refuses before any step is
  undone to roll back a transaction while a newer transaction recorded
  under the same host name still holds a change Kensa can restore, and
  names the --txn rollbacks to run first, newest first when their order
  is known. The check is made once, before the first step. A step that
  failed to apply does not count. Before, rolling back the older of two
  such changes first, across two sessions or with --txn, left the state
  between the two changes while reporting success.

- kensa rollback --txn, and the library's Rollback, no longer undo a
  step already restored by the transaction's own run or an earlier
  rollback, and refuse before any step is undone when none is left or
  the transaction is already rolled back or recovered. Before, after
  --start had rolled back two rules that changed one file, rolling back
  the newer one again put the older rule's change back while reporting
  success.

- A sysctl_set rollback now reads the running value back and reports a
  partial restore when it differs from the captured value, naming the
  key and both values; for a key the kernel does not change at runtime
  once set, such as kernel.kexec_load_disabled, it adds that the value
  holds until a reboot. A read-back that fails on the host is reported
  as not confirmed. Before, a
  rollback over SSH reported success when sysctl -w exited 0, which
  procps-ng 3.3.17 does when the kernel refuses the write; rolling back
  kexec-load-disabled on RHEL 9 reported success while
  kernel.kexec_load_disabled stayed 1.

- kensa rollback now refuses, before changing anything, to roll back a
  transaction when a newer transaction on the same host holds a change no
  rollback restores that the rollback may write over: a command_exec,
  grub or crypto subpolicy step, even one recorded as failed or finished
  by kensa recover, or a step recorded as failed that may have written
  the same file, line or kernel setting the rollback restores. A failed
  package, service or audit rule step counts against every older rollback
  of the same kind on the host. Manual steps and stored checks do not
  count. The refusal names
  each such transaction and the command to run instead, with the new
  --accept-unrestorable flag naming exactly those transactions; that
  rollback is reported partial and names them, the acceptance is recorded
  with the rollback's outcome, and the text output of kensa history,
  rollback --info and rollback --list --detail marks it. rollback --start
  takes the same flag. Before, such a rollback reported success while it
  wrote over the newer change.
- kensa recover no longer reports the host unchanged for an interrupted
  transaction, or a resumed restoration, whose command_exec, grub or
  crypto subpolicy step may have run: it names that step, which no
  rollback restores, and exits non-zero.

- kensa rollback no longer reports success for a transaction with a
  command_exec, grub or crypto subpolicy step when its safety record is
  clear and no other step fails or is partial: it restores the other
  steps, reports the rollback partial and exits non-zero, naming each
  step it left in place, since no rollback restores it. The transaction
  keeps its status, and kensa history, rollback --info and rollback
  --list --detail name those steps. rollback --start counts such a
  member partial and goes on to the older ones; in its JSON output that
  member has success false and partial true. Before, rollback --start
  reported such a session succeeded and exited 0 while the step's change
  stayed on the host.
- rollback --start now names each member of the session it does not roll
  back that may have changed the host and is not known to be restored: a
  command_exec, grub or crypto subpolicy step, a step recorded as failed,
  an applied step no rollback restored, a run left unfinished on the host
  (with the command that finishes it), or a rollback_failed status. It
  counts that member in partial but not in attempted and exits non-zero,
  on every later --start too. A session in which a rule failed to apply
  therefore now ends rollback --start with exit 1: it names that member
  and exits non-zero, and when the member's run is unfinished on the
  host, the other members are refused until it is finished. Before, rollback --start skipped such a member and could
  exit 0 with its change in place.
- rollback --start over a session in which a command_exec, grub or
  crypto subpolicy step, or a step recorded as failed, ran after another
  change it may reach now refuses until you accept it with
  --accept-unrestorable, as it already did for such a step in a newer
  session.


### Security

- **Go 1.26.12.** Building from source requires Go 1.26.12 or later.
  CI and release builds use the version in `go.mod`. This update includes
  the earlier Go 1.26.11 fix for GO-2026-6859 in `net/http`.

- A remediation no longer changes a file through a symbolic link. Before,
  file_content, file_absent and file_permissions recorded the link's own
  mode (0777) while chmod and chown acted on the file it points to, so a
  rollback could make that file world-writable. Every path a step touches
  is now checked before the first change, and again at apply and rollback
  over direct SSH; a symbolic link at the path is refused, and so is a
  symbolic link among its parents unless, resolved one link at a time,
  every link on the way is owned by root and sits in a root-owned
  directory closed to group and other writes (or sticky), and the
  directory it reaches is root-owned and closed to group and other writes,
  as are its own parent directories (or sticky). Merged-usr links such as
  /lib -> usr/lib pass. config_set, config_append, pam_module_arg,
  pam_module_configure, mount_option_set, config_set_dropin, cron_job,
  sysctl_set, kernel_module_disable, audit_rule_set and dconf_set apply the
  same check over direct SSH to the files they write, including a link
  whose target does not exist. In agent mode, where writes already refused
  a symbolic link anywhere on the path, that refusal now comes before the
  step's first change; pam_module_configure and file_permissions, which
  have no agent-mode writer of their own, apply the direct-SSH rule above
  in agent mode too. A find-based file_permissions rule checks the files
  it selected just before it changes them, not in the same command. A rollback of a pre-state recorded through a link
  by an earlier release is refused rather than applied; for file_absent, a
  pre-state recorded by an earlier release with mode 0777 is refused at
  rollback with a message saying the path was most likely a symbolic link,
  to be re-created by hand as a link to its original target. A path with
  a '..' component is refused on every transport; no shipped rule has one.
- A remediation that would replace a file and so lose what rollback cannot
  restore is now refused before any change: a second hard link, a POSIX
  ACL, a file capability, an IMA or EVM signature, or any other extended
  attribute except the SELinux label. This covers the writers that publish
  a new file in agent mode, file_absent over direct SSH, and config_set,
  pam_module_arg, pam_module_configure and mount_option_set where they
  edit with sed or awk; a pam_module_arg rule that edits several files
  checks all of them before editing the first. Where the edit is GNU
  sed -i, which keeps a POSIX ACL, refusing an ACL is conservative; the
  other attributes and hard links are still lost there. The rollbacks of
  pam_module_arg and dconf_set check every file they restore for a
  symbolic link in each restore, so a link at one file stops the
  restore of all of them. file_permissions refuses a
  chown that would clear a file capability. Extended attributes are read
  with getfattr, or with Python where getfattr is not installed, and
  capabilities with getcap; the step is refused when no such tool is
  present or it fails. The install guide lists these target-host tools. The refusal names the file and the reason. On the
  stock images measured, no rule's target is refused apart from the
  authselect case below.
- On a host where authselect manages /etc/pam.d/system-auth and
  password-auth (any RHEL 8, 9 or 10 host with a selected profile), the PAM
  remediations that edit those files directly (pam-password-sha512,
  pam-unix-use-authtok, pam-unix-enabled) now refuse instead of replacing
  authselect's link with a plain file. Rules with an authselect
  implementation are unaffected.
- Rolling back a file_permissions rule that selected many files with find
  (for example library-dirs-group-owner on RHEL 9, about 1,800
  directories) failed because the restore command exceeded the system's
  argument limit, leaving the host changed; kensa rollback --txn exited
  0. The restore now runs in commands
  sized to stay under that limit, including the quoting --sudo adds. If
  one fails, the rollback is reported as failed, not partial, with the
  exact number of files restored and not restored, or the lowest and
  highest possible number when the failed command could not report its
  progress, and kensa rollback --start exits non-zero. A selection
  with a file whose path is too long, after quoting, for its own restore
  to fit in one command is refused before any change.
- In agent mode, a step whose captured footprint cannot be built is now
  refused before apply, instead of proceeding unchecked.
- cron_job over direct SSH set an existing cron file to mode 0644 and
  restored only its content, so a rollback that reported success left a
  0600 file at 0644. Capture now records the mode and rollback restores
  it, on either transport. A pre-state recorded by an earlier release, which has no mode,
  restores the content and reports a failed rollback that says the mode
  is unknown.
- mount_option_set over direct SSH rewrote /etc/fstab as a new file that
  took the session's umask, the connecting user as owner and a newly
  assigned SELinux label, on apply and on rollback. The new file now takes
  the mode, owner and, where SELinux is enabled, the label of the one it
  replaces; a failed label copy fails the step before fstab changes. In
  agent mode an existing fstab keeps its mode, owner and label.
- Rolling back a file_permissions rule that changed only the mode ran
  chown anyway, and chown clears a file capability even when the owner
  does not change, so a rollback stripped capabilities it never recorded.
  Rollback now runs chown only when the owner or group differs from the
  recorded one.
- In agent mode, rewriting an existing file gave it the owner and group
  the agent runs as (usually root) and a newly assigned SELinux label, and
  config_set, sysctl_set and the other writers with a fixed mode reset its
  mode. The rewritten file now keeps its owner, group, label and mode; the
  fixed mode applies only to a file the step creates. A rollback of an
  agent-mode change made by an earlier release cannot restore an owner,
  group, label or mode that release already reset.
- Applying file_content with both a mode and an owner, and rolling back
  file_content or file_absent, set the mode before the owner,
  and chown clears setuid, and setgid on a group-executable file, even
  when the owner does not change, so such a file came back without those
  bits while the apply or rollback reported success. The owner is now set
  first and the mode after it, on both transports, and the mount_option_set fstab rewrite
  copies the owner before the mode. When the owner, mode or label cannot
  be restored after the content was put back, the rollback is now
  reported as failed rather than partial.
- Rolling back file_permissions, file_content or file_absent on a file
  whose owner or group has no name (stat shows UNKNOWN), such as a file
  in /usr/local/bin left by a removed user under system-commands-owner,
  failed at the chown. file_permissions left the file without its owner
  and its mode. file_content and file_absent put the content and mode
  back but not the owner and group, nor the SELinux label where the file
  was re-created, and in agent mode reported the rollback as partial.
  Rollback now restores the owner and group by number (chown +UID:+GID,
  which GNU coreutils and uutils accept), and file_content and
  file_absent now record the numbers at capture. When a pre-state from an
  earlier release records an owner or group by name only, rollback first
  checks that the name still exists on the host, and refuses before any
  change if it does not or if it is UNKNOWN.
- file_permissions find-based rules now read file names safely and
  refuse a recorded member outside the rule's search roots. A find-based
  change recorded by an earlier release cannot be checked this way, so
  its rollback is refused before any change. One file whose name cannot
  be recorded exactly, such as a name that is not valid UTF-8, makes a
  find-based rule refuse before any change.

  When kensa remediate refuses a step, nothing is changed. Most of the
  checks above run while the step's prior state is recorded, and a refusal
  there is reported as errored. A refusal when the change is applied, such
  as a condition that appeared after the prior state was recorded or, in
  agent mode, a symbolic link or an extended attribute found just before
  the write, is reported as refused or rollback_failed, as the
  compatibility entry on refusals under Changed describes. In agent mode
  most configuration-file edits check for a symbolic link just before the
  write rather than while recording, so pam-password-sha512 and
  pam-unix-use-authtok on an authselect host are refused when the change
  is applied there, and are reported as errored over direct SSH. For an
  errored step, remediate -o json does not yet include the reason, which
  the default output shows. When kensa rollback --start refuses to roll
  back a transaction, that transaction stays committed and the reason is
  in per_txn[].error.

## v0.13.0 (2026-11-08)

A minor release in which new evidence uses schema v2, which also signs
rollback results. Upgrade every verifier before any producer, because older
`kensa verify` rejects v2. `kensa verify` now rejects v1 by default; pass
`--accept-legacy-v1` to accept it with a warning. Automation must check the
exit status and `accepted`, not `.valid` alone.

### Breaking change (pre-1.0)

- **New evidence uses schema v2, which also signs rollback results.**
  Historical v1 records and their signatures are unchanged.
- **Older `kensa verify` rejects v2.** v0.12.0 reports v2 evidence as an
  unknown version.
- **`kensa verify` rejects v1 by default,** even when its signature is valid.
- **`--accept-legacy-v1` accepts v1 with a warning.** The warning reads
  "Legacy v1 signature is valid; rollback results are not authenticated." It
  still prints under `--quiet`.
- **JSON output separates the signature from the decision.** `valid` is still
  cryptographic validity. `accepted` is the CLI's decision.
  `rollback_results_authenticated` is true only for verified v2. The Go API's
  `Valid` is unchanged.
- **Automation must not read `.valid` alone.** Check the exit status and
  `accepted` instead.
- **Upgrade verifiers before producers.** Keep a v2-capable verifier and its
  public keys, even after reverting a producer.
- **v2 keeps exact numeric tokens.** v1 reads still normalize numbers to
  float64. Check any code that assumes a concrete Go number type.
- See [evidence migration](docs/guide/07-integration.md#evidence-migration-for-v0130).

### Known limits

- **The cached agent binary is not rehashed.** The agent bootstrap reuses a
  cached agent binary on the target without hashing it again. Only root on
  the target can replace that file.

### Changed

- **`make test` builds first,** so contributors' subprocess tests use a
  freshly built `bin/kensa`.

### Fixed

- **The agent waits for recovery to finish.** An agent could exit before its
  recovery finished. It now waits for recovery to complete. Recovery can take
  longer than 60 seconds while earlier operations finish. An agent waiting
  on an unconfirmed completion stays alive until it is confirmed.
- **The deadman timer's descriptors are no longer used after close.**
- **Agent and parent diagnostics for one session no longer interleave.** If
  the sudo password cannot be sent to the agent, the agent process is stopped.

### Security

- **Go 1.26.10 and golang.org/x/text v0.41.0.** This is a security update.
  Building from source needs Go 1.26.10 or later.

## v0.12.0 (2026-09-27)

A minor release for programs that link Kensa as a library. They can now load
the rule corpus embedded in the Kensa module, so the engine and the corpus
they use come from one module version. Nothing changes for the standalone
`kensa` binaries: they still read the corpus at run time. The `kensa-rules`
package installs the same rule files as v0.11.1, and its README is updated.

### Known limits

- **Standalone packages can still be paired wrongly.** The embedded corpus
  protects programs that link Kensa. It does not stop an older `kensa` binary
  from being installed beside a newer `kensa-rules` package. In that pairing
  the older engine can fail to load the corpus or skip rules whose variables
  it does not know. Package-level protection is being designed separately.
- **Two checks after release are manual.** In CI, the module-consumer check
  shows that the embedded corpus matches the committed rule files. After a
  release, run `scripts/check-module-consumer.sh --public VERSION` to check
  that the downloaded module contains the expected rules. Separately, verify
  the release tag's signature and confirm that it points to the approved
  commit. The script does not check the tag's signature.

### Added

- **The rule corpus is available embedded in the Kensa module.** Package
  `github.com/Hanalyx/kensa/rules` holds the corpus of the module version
  itself, and `rules.FS()` returns it as a file tree. A program that links
  Kensa, such as OpenWatch, can load it with the new `pkg/kensa` loaders
  `LoadRulesFS`, `RuleVariablesFS` and `LoadRuleSummariesFS`. Its engine and
  its corpus then come from one version. Until now such a program read the
  corpus from the separately installed `kensa-rules` package, and an engine
  older than that corpus could not load it: engine 0.9.0 loads no rules from
  corpus 0.10.0.
- **The file-tree loaders behave as the directory loaders do.** `LoadRulesFS`
  and `LoadRuleSummariesFS` are strict, as `LoadRules` is: one bad file or
  undefined variable fails the whole load. `RuleVariablesFS` is lenient, as
  `RuleVariables` is. There is no path resolution or explicit-file list for a
  tree, and paths in errors are relative to it.

### Changed

- **The `kensa-rules` package is built from a staged copy of the corpus.**
  `rules/` now also holds the Go source of the embedded package, which must
  not be installed. The package still installs the rule files under
  `/usr/share/kensa/rules` with the same layout, modes and content as
  v0.11.1, plus the corpus README, which now also describes the embedded
  package and the one-level layout rules must follow. The standalone `kensa`
  binaries do not embed the corpus.
  They still read it at run time, so `kensa-rules` can update it without a
  binary release.

## v0.11.1 (2026-09-26)

A patch release with one change: `kensa recover` now refuses to restore an
interrupted transaction whose journal and captured state do not agree step
for step, or that names a mechanism this kensa does not register. It used to
crash on such an entry, or, with an agent, send it for restoration unchecked.
The command now exits 1 when it refuses anything. Read the entry below before
upgrading automation that runs `kensa recover`.

### Changed

- **`kensa recover` refuses a transaction it cannot match step for step.**
  Before restoring anything, recovery now checks that each interrupted
  transaction's journal and its captured pre-states agree: every step appears
  once on each side, the mechanisms match, this kensa has a handler for each
  one, and each step's recorded capturability matches its handler. A
  transaction that fails any check is refused whole. Nothing is restored for
  it, no result is recorded, and its journal entry and captured state stay in
  place. Other transactions in the same run are still recovered.

  Previously recovery restored whatever the captured state named, and could
  crash outright on a mechanism the running kensa does not register, for
  example after a downgrade. Restoring only the steps that check out was
  rejected on purpose: steps can depend on each other, and a partial
  restoration can leave a combination the host was never in.

  **Exit status.** `kensa recover` now exits 1 when any transaction is
  refused, after listing each one and its findings on stderr. The
  transactions it did recover are still listed. Automation that treats a
  zero exit as "recovery finished" should check for this.

  **A refused transaction stays open.** It can be recovered by a later run,
  for example with a kensa that registers the missing mechanism. A missing or
  ambiguous captured state cannot be rebuilt, so some refused transactions
  will need manual recovery. Before running recovery again for a refused
  transaction, check whether the host changed since the interruption:
  recovery restores the state captured before it, over any later change to
  the same settings.

  This ships in a patch release under a one-change exception to the rule that
  atomicity-contract changes are major; see `VERSIONING_PLAN.md`. It was
  verified offline, with isolated stores, not on a live host.

### Known limits

- Verified offline, with isolated stores and a test agent that always
  reports success, not on a live host. How a real agent answers a mechanism
  it does not register is not verified.
- Recovery still reports `recovered`, with `HostUnchanged: true`, for a
  transaction whose non-capturable step may have run before the
  interruption. This release does not change that; it is tracked separately.
- A refused transaction stays open. Recovering it later restores the state
  captured before the interruption over any change made since, so check the
  host first.

## v0.11.0 (2026-09-20)

Two engine corrections lead this release, both to what Kensa reports rather
than to what it does on a host. Evidence records are signed over their final
contents, so `kensa verify` accepts records it used to reject. And a
remediation step that fails partway now reports the host as unconfirmed
instead of restored, which OpenWatch shows as "Partially applied" with an
inspection prompt where it used to show "Reverted, host unchanged". Expect
more of those prompts: a handler that failed without changing anything reports
the same way, because the engine has no evidence either way. The rest is two
CLI additions, a CLI change announced since v0.1, and a supply-chain
hardening pass over CI. The frozen `api/` package gains no field and loses
none; OpenWatch confirmed no consumer change is needed.

### Changed

- **CI builds specs with Specter v0.15.0**, up from v0.13.2, and verifies the
  release archive before it runs. Both installers now download the complete
  archive, check it against a pinned SHA-256, and extract only on a match. A
  mismatch fails the job and is never treated as a download problem, so it
  cannot fall through to a source build and quietly change where the tool came
  from. An unreachable archive keeps the behavior each job had before.

- **`specter.yaml` no longer declares `system.tier`.** v0.15.0 reports it as
  inert and deprecated. Every spec already declares its own tier, so the field
  supplied no default and removing it changes no verdict. The manifest comment
  said otherwise and now says what is true.

- **`kensa coverage` always reports framework control coverage.** It required
  `--framework` to produce that report and otherwise listed handler mechanisms,
  so the command's meaning depended on whether a flag was present. Running it
  without `--framework` is now a usage error naming the required flag, and
  never falls back to the mechanism listing. `kensa mechanisms` is the only
  name for that listing.

  `--rules-dir` stays conditional: required for a framework whose controls
  kensa reads from your corpus, not required for one that ships an embedded
  objective catalog, which today means `nist_800_171`.

  A script calling bare `kensa coverage` for the mechanism list must call
  `kensa mechanisms` instead. It previously exited 0 with a warning; it now
  exits 2.

### Removed

- **The `kensa coverage` repurpose warning and `KENSA_NO_REPURPOSE_WARNINGS`.**
  The warning said the command would change meaning "in v0.2", which shipped
  2026-05-28, so it named a version an operator could no longer act on. The
  change it announced is the one above. Setting the variable now does nothing.
  `KENSA_NO_DEPRECATION_WARNINGS` is unaffected.

### Added

- **`kensa-validate` reports unresolved variables.** A rule referencing a
  `{{ name }}` that no built-in default defines used to validate clean, and the
  mistake surfaced later as a rule silently skipped at scan time. The validator
  now emits a `W006` warning naming each unresolved variable, once per name per
  file. References are read from the raw file, comments included, because
  substitution runs over the bytes before the YAML is parsed, so a name in a
  comment is a reference the loader fails on. Site-defined names are declared
  with the repeatable `--declare-variable NAME`, which rejects names the
  substitution grammar could never match. Unresolved variables are warnings,
  not errors, because a site supplies its own variables later; `--strict`
  promotes them as it does every other warning. The shipped corpus reports
  none.

- **`kensa list variables --rules-dir DIR`** names every rule variable the
  corpus references, with the type and default Kensa ships for it, whether that
  default is a value, deliberately empty, or absent, and the rules that use it.
  Some variables ship empty on purpose, because only a site can say what its own
  authorized set contains, and nothing in the CLI said so before. Text and
  `--format json` carry the same values; the JSON keeps declared shapes, so an
  integer stays a number, a list stays an array, and a string keeps its bytes.
  Like the other corpus commands it describes a corpus rather than a host: it
  reads the built-in defaults only, never your own configuration.

### Fixed

- **A failed remediation step no longer reports the host as restored.** When a
  remediation handler failed partway, Kensa reported `rolled_back` with
  `HostUnchanged: true`. The engine does not reverse a step whose own apply
  failed, and it cannot know what that step changed before failing, so the
  host could still carry a partial change while the record said it had been
  restored. Those transactions now report `rollback_failed` with
  `HostUnchanged: false`, which is the status that means the host is in an
  unconfirmed state. Steps that succeeded and could not be reversed keep their
  stranded marking, and the flag is never set on the step that failed.
  Transactions whose steps all applied are unaffected: a clean reversal after
  a failed validation still reports `rolled_back`.

  In OpenWatch this moves the affected remediations from "Reverted, host
  unchanged" to "Partially applied" with an inspection prompt. That is the
  point: those hosts may need a look. It also means a handler that failed
  without changing anything now reports an unconfirmed restoration, because
  the engine has no evidence either way.

- **Evidence signature verification is fixed** for partially applied
  transactions with stranded steps, and for returned evidence after a
  terminal persistence failure. The engine settles every signed field before
  signing and gives the envelope its own copy of the data, instead of
  changing the payload afterwards. The fix does not repair previously
  affected records and does not change rollback behavior.

- **`kensa list frameworks`, `kensa coverage --framework` and `kensa info` now
  read the whole corpus.** They loaded rules with no variables, so every rule
  carrying a `{{ name }}` template was dropped before the count was taken and
  each command reported fewer rules, controls and frameworks than the corpus
  holds. `kensa info` reported such a rule as not found. They now resolve the
  same built-in defaults the scan path uses. These commands describe the corpus
  rather than a host, so they read the built-in defaults only and ignore
  operator configuration: the same corpus answers the same on any machine.
  `check` and `remediate` were never affected.

### Security

- **Vulnerability reports now go through GitHub private vulnerability reporting.**
  The release-verification key is not an encryption key, and ordinary email is
  reserved for non-sensitive coordination. The security policy now also reflects
  support for operator-supplied sudo passwords.

- **Go 1.26.8 closes five standard-library vulnerabilities Kensa calls.**
  `govulncheck` reported the build as affected by GO-2026-6218 (`net/url`),
  GO-2026-6090 (`crypto/tls`), GO-2026-5026 (`net/http`), GO-2026-6088
  (`encoding/xml`) and GO-2026-5972 (`encoding/asn1`). Go 1.26.6 shipped the
  standard-library repairs that clear all five, and Go 1.26.8 carries them
  along with the later Go 1.26 patch fixes: `net/http` in 1.26.7, and cgo, the
  compiler, the runtime, `debug/elf` and `os` in 1.26.8. Those later fixes are
  taken because they come with the release, not because Kensa was shown to
  exercise them. The `go` directive in `go.mod` now reads 1.26.8, which every
  CI job and the release build follow, and the scan reports zero called
  vulnerabilities.

- **CI jobs now run with a read-only token.** `ci.yml` declared no
  `permissions` block, so all sixteen jobs inherited the repository's
  permissive default and were handed seventeen write scopes, among them
  `contents`, `packages`, `security-events` and `actions`. None of those jobs
  calls the GitHub API, posts a comment or status, publishes a package, or
  pushes a ref; they check out the repository and run builds, tests and
  linters. The workflow now declares `contents: read`, which also sets every
  scope it does not name to `none`. The release workflow is unchanged: its
  `contents: write` is required to publish a release and was already the only
  scope it asked for.

- **The SBOM generator is installed from a pinned, verified archive.** Both the
  CI snapshot job and the release job piped an installer script straight from
  the `anchore/syft` `main` branch into a shell, so the bytes they executed
  were unpinned and unchecked. In the release job that ran beside the GPG and
  cosign signing secrets, and the SBOM it produces is anchored in the signed
  checksums file. Both call sites now run `scripts/install-syft.sh`, which
  verifies the archive against a pinned SHA-256 before extraction, requires a
  `syft` binary at the archive root, and requires the reported version to match
  the pin both before and after installation. Download, digest, content and
  version failures are all fatal, with no fallback.

- **Every third-party action is pinned to a commit SHA.** All 36 external
  action references used moving tags, so the owner of any of those
  repositories, or anyone who took the account, could move a tag and have the
  next run execute different code. Some of them run in the release job, beside
  the GPG and cosign signing secrets. Each reference now names a full
  40-character commit SHA with its release tag in a same-line comment, which is
  both the readable form and the form Dependabot rewrites when it bumps a pin.
  One trade-off is accepted deliberately: GitHub raises Dependabot security
  alerts only for actions referenced by semantic version, so an advisory
  against a pinned action will no longer open an alert here. Weekly
  version-update pull requests still arrive, and whoever bumps a pin reviews
  upstream advisories for that action at the same time.

- **Checkout no longer leaves a Git credential in the working copy.** Every
  `actions/checkout` step now sets `persist-credentials: false`, and a shared
  script asserts immediately after each one that no credential survived. The
  assertion reads the effective Git configuration rather than the local file,
  because checkout supplies the header through an `includeIf` include that a
  local-scoped lookup cannot see; a local-scoped check would have reported
  nothing either way. No Git operation in CI needed the credential: the two
  fetches read a public repository anonymously, everything else is a local
  read, and the release upload authenticates with its own step-scoped token.

### Known limits

- Two kinds of evidence from earlier versions fail verification, and neither
  is repaired or re-signed, because rewriting them would mean signing evidence
  after the fact. **Stored records** of a partially applied transaction with a
  stranded step: those were persisted with a signature that no longer matched
  their contents. **Returned envelopes** handed back to the caller after a
  committed, rolled-back or staged result was demoted because its persistence
  failed: the engine rewrote the decision inside a signed envelope. Those
  envelopes were not stored by Kensa, since storing them is what had failed;
  whether a caller kept one is not something Kensa can establish. A
  persistence failure that did not demote the result left the signature
  intact. Records on every other path are unaffected.
- The v1 evidence envelope serializes `rollback_results` but does not cover it
  with the signature. Editing that field in a stored record does not
  invalidate verification. Authenticating it changes the signed bytes and needs
  a new schema version that a verifier can tell apart from v1; that work is
  tracked and not in this release.
- Both engine corrections were verified offline, with isolated stores and real
  signatures, not on a live host.

## v0.10.0 (2026-08-10)

### Added
- **`flaw-remediation-window`** reports how long the oldest pending security
  advisory has gone uncorrected, measured against `flaw_remediation_max_days`.
  Declare that variable or the rule skips and names it. Kensa ships no default
  deadline. A host whose repositories are unreachable fails rather than passes.

- **`authorized-privileged-users`** reports any account able to act as root that
  is not in `authorized_privileged_users`. It observes wheel and sudo group
  membership, direct sudoers entries, and any UID 0 account. Declare the
  variable or the rule skips and names it.

- **`authorized-listening-ports`** reports every listening TCP and UDP port not
  in `authorized_listening_ports`. Declare the variable or the rule skips.
  Remediation is manual.

- **`authorized-enabled-services`** reports every enabled systemd service not in
  `authorized_services`. Declare the variable or the rule skips. Expect roughly
  30 members on a RHEL base install and 50 on Ubuntu.

- **`authorized-network-protocols`** reports every protocol registered in
  `/proc/net/protocols` that is not in `authorized_network_protocols`. Declare
  the variable or the rule skips. Expect 18 members on RHEL 9, 17 on Ubuntu 22.

- **`authorized-service-accounts`** reports every account below UID 1000 that
  holds a login shell and is not in `authorized_service_accounts`. Declare the
  variable or the rule skips. Remediation is manual.

- **A `set_compare` check method** for controls that ask whether only approved
  members are present. It runs one observing command on the host and compares
  the output against a declared set. A member that is authorized but absent is
  reported and does not fail. An empty declared set is a skip and can never
  become a pass. A variable no tier declares leaves the rule skipped, naming the
  variable to declare.

- **`alias_separator` on `set_compare`**, for when one thing on the host answers
  to several names. Each observed line becomes one entity, authorized if any of
  its names was declared, so a host emitting both a name and a UID does not
  report the UID as an unauthorized extra.

- **A rule variable can hold a list.** Declare it as a YAML list, or pass
  comma-separated members on the command line:

  ```yaml
  variables:
    authorized_local_accounts: [owadmin, deploybot]
  ```

  Members cannot contain a comma or whitespace; Kensa rejects the file rather
  than splitting one into members nobody declared. Scalar variables are
  unchanged.

- **Variable values are checked against a declared type before a host is
  contacted.** A value that does not match its type is refused, with the file
  named. Quote any value whose leading zero matters: YAML reads
  `root_umask: 027` as the number 23, which is now refused rather than applied.
  On the command line values are checked as text, so `--var pam_faillock_deny=5`
  keeps working while `three`, `3.5` and `600s` are rejected where a whole
  number belongs. A variable Kensa ships no default for is not type checked.

- **`not_assessable_exit` on a command check.** A rule nominates one exit code,
  and the engine records that run as skipped with whatever the check printed as
  the reason. Opt-in: without the param every exit code keeps its meaning.

- **NIST SP 800-171 Rev 2 now appears in scan output as a framework.** 324 rules
  carry reviewed references at assessment-objective granularity, `3.1.11[b]`
  rather than `3.1.11`:

  ```
  shell-timeout   nist_800_171  3.1.11[b]
                  nist_800_171  3.13.9[c]
  ```

  As with `nist_800_53`, a reference carries no verdict and several rules may
  cite one objective. **Do not compute coverage by counting references.** Use
  `kensa coverage --framework nist_800_171`, which reports covered objectives
  against a measured denominator.

- **A `directory_joined` capability**, so a rule can tell a host whose users are
  local from one whose identity lives in a directory. The existing `sssd`
  capability reports only that the unit file is installed.

- **A `sssd_configured` capability**, separate from `directory_joined`.
  Certificate and smart card authentication use SSSD with no directory, so the
  two answer different questions.

- **Identity findings now match how the host resolves users.** Two checks run
  only where identity comes from a directory: the PAM auth stack loading
  `pam_sss`, and nsswitch routing group lookups to the directory as well as user
  lookups. With the SSSD service check they report a host that is joined but
  bypassable.

- **A transport modes chapter in the guide**, covering agent mode against direct
  SSH: how the connection is made, what each mode can and cannot do, where
  connection settings come from, how privileges and capability probes interact
  with `--sudo`, and which command uses which mode.

### Changed
- **`no-unauthorized-accounts` reaches a real verdict.** It listed local
  accounts, printed `MANUAL REVIEW REQUIRED` and exited 0, so it reported pass
  on every host. It now compares accounts against `authorized_local_accounts`
  and fails naming any account not in it. Members may be user names, numeric
  UIDs, or a mix.

  **On a fleet that has not declared the set, this rule moves from pass to
  skipped.** That is a verdict change on shipped STIG and 800-53 surface.

- **`suid-sgid-files-reviewed` now compares the full SUID and SGID inventory
  against `suid_sgid_baseline`** instead of asking a human to. The
  world-writable check it already had is unchanged and still runs first.

- **Seven more policy thresholds are operator-declarable**: password maximum and
  minimum age on existing accounts, the PAM SHA-512 rounds floor, the legacy
  `pam_faillock` lockout count, the `pam_faildelay` interval, root's umask, and
  the audit log partition capacity.

  Four reuse a variable a sibling rule already owned: `login_defs_pass_max_days`,
  `login_defs_pass_min_days`, `shadow_crypt_min_rounds` and `pam_faillock_deny`.
  Three are new: `pam_faildelay_microseconds`, `root_umask` and
  `audit_log_partition_min_kb`. Every default is the value the rule previously
  hardcoded, and each check still compares "at least as strict as", so no
  verdict changes until you declare one.

- **Session-inactivity rules compare against a period you can declare** rather
  than a benchmark constant. `gdm-idle-delay`, `gdm-screensaver-lock`,
  `logind-idle-session-timeout` and `shell-timeout` read
  `gdm_idle_delay_seconds`, `gdm_lock_delay_seconds`,
  `logind_idle_timeout_seconds` and `shell_idle_timeout_seconds`.

- **`shell-timeout` now covers Ubuntu as well as RHEL and reads TMOUT the way a
  shell resolves it**, walking `/etc/profile`, `/etc/profile.d/*.sh` in sorted
  order, `/etc/bashrc` and `/etc/bash.bashrc`, and stopping at the first
  `readonly` assignment. Default is 600 seconds.

  **RHEL hosts configured between 601 and 900 seconds change from pass to fail.**

- **`shell-timeout` requires TMOUT to be readonly, on RHEL only.** A plain
  assignment can be switched off with `TMOUT=0` or `unset TMOUT`. DISA requires
  the locked form on RHEL and not on Ubuntu, so the requirement follows the
  platform. Remediation writes `declare -xr TMOUT=<value>`; the two-line
  spelling is also accepted.

- **`faillock-pam-deny-legacy` compares the lockout count** instead of matching
  `deny=[1-3]`, which could not express an operator-declared bound. `root-umask`
  gained the same treatment for its per-digit comparison.

### Removed
- **`shell-timeout-600` and `shell-idle-timeout-tmout` are merged into
  `shell-timeout`.** They were one control split by framework and by operating
  system; the threshold that separated them is now a variable.

  `shell-timeout` declares `supersedes: [shell-timeout-600,
  shell-idle-timeout-tmout]`, so a rule set that still carries them reports them
  skipped rather than double-reported.

### Fixed
- **`security-updates-installed` reported compliant on a host with 384 pending
  updates.** It now reports fail and names the count. A `dnf` failure is also a
  failure, where it previously read as patched.

- **Eight audit and session rules did not run on RHEL 8**, reporting "not
  applicable" so the host was never checked: `logind-idle-session-timeout`,
  `auditd-write-logs`, `auditd-immutable-rules`, and `audit-cmd-init`,
  `-poweroff`, `-reboot`, `-shutdown` and `-sudoedit`. **A RHEL 8 scan will now
  report findings for these rules that it did not report before.**

- **`no-unauthorized-accounts` did not run on RHEL 8 or RHEL 9**, reporting "not
  applicable" so the host was never checked for local accounts nobody
  authorized. It now runs on RHEL 8 and later and on Ubuntu 22.04 and later.

- **Five remediation mechanisms could cut the SSH control channel without arming
  the dead man timer**, leaving the 52 rules that use them unprotected:
  `crypto_policy_set`, `crypto_policy_subpolicy`, `apt_absent`,
  `authselect_feature_enable` and `pam_module_arg`.
  Setting a host to FIPS regenerates the SSH daemon's accepted key algorithms
  without ed25519, which locks out an operator using a modern default key.

- **Four rules gated on a capability that was never probed, so their real check
  never ran.** `nftables-default-deny`, `nftables-base-chains`,
  `nftables-loopback` and `journald-to-rsyslog` gate on `nftables_active` or
  `rsyslog_active`, neither of which was probed, so each fell through to a
  default that answered a different question: `nftables-default-deny` passed a host whose
  ruleset was `policy accept`, and `journald-to-rsyslog` passed everywhere. Both
  capabilities are now probed and the permissive defaults are removed, so a host
  the rule does not apply to reports skipped.

- **Two rules reported compliance when the tool they inspect was absent.**
  `selinux-user-mapping` and `firewalld-loopback-source` now gate on the
  `selinux` and `firewalld` capabilities and skip with a reason. A host where
  SELinux is enforcing but `semanage` is absent now fails rather than reporting
  an empty mapping as compliant.

- **A rule skipped for an undeclared variable now appears in the results.**
  `kensa check` warned on stderr and dropped the rule, leaving no trace in
  machine output. It is now reported as `skipped`, carrying its severity and the
  name of the variable to declare.

- **Agent mode ignored `--port` and `--key`, and could reach a different host
  than the one named.** `-H 127.0.0.1 -P 2231` connected to port 22. The agent
  session now multiplexes over the connection that bootstrapped it, inheriting
  port, identity file, host key policy and authentication method, and gains SSH
  password authentication. If that connection is unavailable Kensa refuses and
  names the workaround rather than falling back to a bare connection.

- **Two connections to one host shared a control socket**, so closing one tore
  down the other. The connection the agent uses is now private to it.

- **A local-accounts host no longer fails for not running SSSD.**
  `sssd-service-enabled-active` demanded SSSD of every Ubuntu host. It now skips
  where identity is local, and covers RHEL as well.

- **A host configured for certificate login no longer reports skipped when its
  SSSD daemon is dead.** It now fails, which is the true verdict.

- **The directory probe no longer reports a never-joined host as joined.** It
  looks for a configured `[domain/...]` section rather than testing that
  `sssd.conf` exists, which an unprivileged caller can never read.

- **A declared framework key with no value is now a validation error.** Twelve
  rules carried one, which read as mapped to a human and unmapped to a coverage
  query. The twelve were removed rather than populated, because filling them in
  would have meant inventing citations. `kensa-validate` rejects the pattern.

- **`--cap-check` rejected capabilities the engine does detect.** A rule gating
  on `ufw`, `apt`, `apparmor`, `dpkg` or three others failed validation even
  though those are probed. The known set is now derived from the probe list.

- **The `--config-dir` help text described a state the code left long ago.** It
  said only `defaults.yml` was read; `hosts/<hostname>.yml`, `conf.d/*.yml` and,
  in inventory mode, `groups/` are read as well.

## v0.9.0 (2026-08-03)

### Fixed
- **Eight rules wrote drop-in files their target format cannot parse.** A rule using
  `config_set_dropin` joins its key and value with `=` unless it says otherwise, which is right
  for systemd and pwquality drop-ins but wrong for sudoers, `limits.d`, `profile.d`, `rsyslog.d`
  and `chrony.d`, which separate fields with a space. `sudo-use-pty` therefore wrote
  `Defaults=use_pty` into `/etc/sudoers.d/`, which `visudo -c` rejects; a malformed file there
  can stop `sudo` working for every user on the host.

  None of the eight could ever have succeeded: each rule's own check looks for the
  space-separated form, so every run applied the change, failed its post-apply check, and rolled
  back. No host was left broken, because that is what the validate-then-rollback cycle is for,
  but the rules never took effect either. `shell-profile-umask` is the clearest case: `umask=077`
  in a shell profile sets a variable named `umask` and leaves the umask at its previous value,
  measured on RHEL 9.6 as `0022` unchanged.

  All eight now specify a space separator. Verified on a live host: the sudoers rules write
  `Defaults use_pty` and `Defaults logfile="/var/log/sudo.log"`, and `visudo -c` parses the whole
  tree.

- **Rollback of a `service_enabled`, `service_disabled` or `service_masked`
  transaction now restores the state the host was actually in.** Earlier
  releases recorded a unit's enable state and running state under each other's
  keys whenever capture ran over the shell path, because `systemctl show`
  returns those two properties in its own order rather than the requested one.
  A rollback built from such a record could act on the wrong layer or issue
  nothing at all while reporting success.

  In the shipped rule corpus this reaches 25 `service_masked` rules and 14
  `service_enabled` rules, covering units such as `avahi-daemon`, `cups`,
  `dnsmasq` and `dovecot`. There are no `service_disabled` rules today, so that
  mechanism is affected only for callers driving it directly. The observed
  outcome was under-restoration: a unit left stopped and disabled that the
  rollback reported as restored, rather than a service being started.

- **`service_disabled` rollback no longer starts a unit that was stopped.** A
  unit recorded as enabled but not running came back running after a rollback,
  because both layers were collapsed onto a single `enable --now`. The enable
  and active layers are now restored independently. No shipped rule uses this
  mechanism; it affects callers using it directly.

  **What you need to do.** Many transactions recorded before this release hold
  the two values transposed and cannot be rolled back safely. Kensa refuses a
  record it can PROVE is transposed, meaning each value is unmistakably the
  other field's, with a failed rollback result, and issues no command to the
  host. That proof is not always available: when one of the two values is
  empty, which systemd reports for a unit it does not know, the record cannot
  be distinguished from a valid one and is acted on. Re-run `kensa check`
  against the host to establish its current state rather than relying on the
  refusal. This affects transactions whose capture used the SSH transport, and
  agent-mode transactions on hosts where the privileged helper could not be
  invoked. The other 21 capturable mechanisms are unaffected.

- **`remediate` aborted before applying anything on hosts with `at` installed,
  in direct-SSH mode.** Arming the deadman timer emitted `at now + <N>
  seconds`, and `at` accepts no unit smaller than a minute on any
  implementation, so the arm failed and the engine refused to apply. The
  failure was safe, the host was never touched, but the affected remediations
  could not run. Agent mode arms through a different path and was unaffected.

  Kensa also no longer counts an `at` job that cannot run. `at` writes to a
  spool and the `atd` daemon executes it; with `atd` stopped, `at` still exits
  zero, still prints a job number, and `atq` still lists the job, so every
  signal said the safety net was armed while nothing would ever fire. This is
  reachable on an ordinary host: installing the `at` package enables `atd`
  without starting it, so a freshly installed machine is in that state until it
  reboots. The queued job is now removed and that scheduler is treated as
  having refused. Where another scheduler is available Kensa uses it and the
  change proceeds; only when every scheduler on the host refuses does Kensa
  decline to apply.

- **The deadman could arm a timer over a rollback script that did nothing.**
  When a transaction produced no rollback commands, Kensa built an empty
  script, scheduled it, and reported a safety net over it. Kensa now schedules
  nothing in that case: no timer, no script on disk. The change still applies,
  because an empty rollback means there is nothing to undo -- several
  mechanisms report success with no work when the system already matches the
  captured state. A capture whose values are wrong is a different problem and
  is refused at capture time, above.

- **The deadman timer did not hold the window it promised.** Four measured
  faults, all on the direct-SSH path:

  - A relative `systemd-run --on-active` countdown is reset to a full fresh
    window by any `systemctl daemon-reload`, and `systemctl enable`, `disable`
    and `mask` each perform one. The timer was pushed back by the very change
    it was guarding, without bound: a 120-second window was measured firing at
    225 seconds, and on another host not firing at all. Kensa now schedules an
    absolute deadline computed on the target host.
  - systemd's default timer accuracy is one minute, so the window could
    overrun by that much. Kensa now pins it to one second.
  - The rollback script was staged in `/tmp`, which Debian-family hosts clear
    at boot before `atd` starts, so an `at` job could survive a reboot and find
    its script deleted. It is staged under `/var/lib/kensa` now.
  - Where both schedulers are armed, both could run the rollback concurrently.
    The script now takes an atomic lock and the losing copy exits without
    acting.

  Canceling the timer now removes every job that was armed and reports a
  failure if any survives, distinguishes a timer that had already fired from
  one that was canceled, and never stops the unit that would be running the
  rollback.

  **Timing, for Go callers embedding the engine:** the deadman window is not
  operator-configurable, and the default is unchanged at 120 seconds. On the
  `at` path that default fires between 121 and 180 seconds, because `at`
  accepts no unit below a minute and truncates to the minute boundary before
  adding the offset. A caller passing a non-whole-minute window can see up to
  119 seconds more than requested. Firing late is the safe direction: a
  deadline that fired early would revert a change still being applied.


- **`api.Plan` documented three fields it never fills.** `HostID`,
  `Capabilities` and `Validators` carry their zero value for every rule on
  every host, while their doc comments promised the target host, the detected
  capability set, and the post-apply validators. A consumer could not tell "no
  validators for this rule" from "not implemented", and at least one plan
  preview rendered the empty field as a statement that nothing verifies the
  fix.

  The three comments now say the fields are reserved, and `EstimatedDuration`
  now says what it is: two seconds per apply step, not a measurement. No field
  was added or removed and no value changed, so nothing recompiles differently.

  **If you render `Plan`:** treat these three as unavailable rather than empty,
  and read capabilities from `ScanResult`. An empty `Validators` does not mean
  the change goes unverified; the validate phase re-runs the rule's own check
  either way.

### Added
- **`kensa.DescribePreState(pre)` renders a captured pre-state as one
  operator-readable line** (`pkg/kensa`), so a consumer can show what a
  transaction found on the host before it changed anything:
  `PASS_MAX_DAYS 99999 in /etc/login.defs`, `auditd, enabled, active`,
  `/etc/shadow, 0000 root:root`. `api.PreState.Data` is mechanism-specific
  with no schema, so this was previously undisplayable without a decoder per
  capturable mechanism, which would break silently as layouts change and as
  values widen across the agent wire. The line now comes from the handler
  that captured the state: every one of the 24 capturable mechanisms
  implements it, guarded by a test that fails if a new capturable mechanism
  ships without one. Works on a pre-state from a `TransactionResult`, a
  `TransactionRecord` read back out of the log, or a `Plan` preview, and is
  derived on read, so it applies to state captured by earlier versions of
  Kensa. `api/` is unchanged: no new field, no wire change, and no effect on
  evidence signatures. The rendered text is a projection, not a contract:
  it carries no stability guarantee, and `PreState.Data` remains the
  authoritative capture. A summary never contains a captured file body:
  credential-named fields redact and multi-line or long values render as a
  size marker.

- **`TransactionResult.AlreadyCompliant`** distinguishes a rule that was
  already in the desired state from one Kensa actually changed. Both report a
  committed transaction, so a consumer reading the status alone could not tell
  them apart: it would report the rule fixed and offer to roll back a change
  that never happened, against captured state describing no change. Kensa's own
  text output had been deriving the same fact by matching a human-readable
  detail string, which is the workaround this field removes the need for.

- **Docs-consistency gate, `make docs-check` (CI job "Docs consistency").**
  Keeps the front-door docs present and in sync: required files exist, the
  CHANGELOG keeps an ISO-dated `## Unreleased` structure, `VERSION` matches the
  newest stamped release, the README states the current version, and
  `SECURITY.md` is linked from README + CONTRIBUTING. README gains
  CI/release/license/security badges and a Security section; CONTRIBUTING gains
  bug-reporting, commit-message, and vulnerability-disclosure guidance. Conventions
  are documented for contributors in `CONTRIBUTING.md`.

## v0.8.0 (2026-07-24)

### Added
- **`config_value` gains an opt-in `dropin_dir` param**: it reads a base
  config file **plus** its `*.conf.d/` drop-in directory together, with the last
  match winning (the conventional drop-in override precedence), and tolerates
  `grep`'s exit-2 on an unmatched glob. Base-file-only checks silently missed a
  value set in a drop-in (the location CIS/STIG remediation writes to) and
  **false-FAILed a correctly-hardened host**. Additive: config_value rules that
  do not set `dropin_dir` are byte-identical to before. First applied to the
  pwquality family (see Fixed).
- **STIG Ubuntu coverage campaign (W7).** `stig-ubuntu22` → **84.0%** and
  `stig-ubuntu24` → **85.6%** (from ~6%), corpus-only, frozen `api/` untouched,
  every tranche adversarial-panel-reviewed + fleet-verified.
- **CIS Ubuntu coverage campaign (W8), in progress.** `cis-ubuntu22` → **41.8%**
  and `cis-ubuntu24` → **38.9%**, including Section 5.3 PAM (pwquality module
  args, PAM software packages, `pam_faillock` unlock_time / even_deny_root).
- **`audit_rule_set` now stages reboot-deferred on immutable-audit hosts
  instead of failing.** On a STIG-hardened host (`auditctl -s` reports
  `enabled 2`) the kernel refuses all runtime audit-rule loads until reboot, so
  the previous behaviour was: write the drop-in, fail the post-apply re-check, <!-- doc-style: allow -->
  roll back to nothing, all 104 `audit_rule_set` rules were unremediable on
  exactly the hosts under assessment. The handler now detects immutability
  (netlink `GetStatus` / shell `auditctl -s`), writes the persist layer, and
  reports a new terminal outcome **`staged`** (reboot loads the change). The
  scan verdict stays honest (`fail` until reboot); the remediation streams a
  distinct `STAGED (reboot required)` row, never a green success. Staged
  transactions are rollback-able (`kensa rollback` removes the staged drop-in
  byte-perfect). Live-verified: immutable stage→rollback (RHEL 9.6/8.10),
  mutable commit→rollback (RHEL 9.8), and stage→reboot→converged (RHEL 8.10).
- **`api/` (frozen contract) additions, additive, no breaking change:**
  `TransactionStatus` gains `staged`; `StepResult` gains a `Staged` field;
  a `Staged` `EventKind` + `StagedData` payload. **OpenWatch must map the new
  `staged` `TransactionStatus`** in `host_rule_state` before the next `go.mod`
  bump, an unmapped value hits its `switch` default. (Wire protocol
  `WireStepResult` carries the new field; codegen-drift gate green.)

### Fixed
- **pwquality checks are now faithful to the CIS/STIG audits (base + `.conf.d/`,
  correct value semantics).** The whole `config_value` pwquality family
  (difok, the credit/minlen/minclass/maxclassrepeat/retry rules, dictcheck) read
  only the base `/etc/security/pwquality.conf` and **false-FAILed a host hardened
  via `pwquality.conf.d/`**; they now read both (last-wins) via `dropin_dir`.
  `maxrepeat`/`maxsequence` now correctly **FAIL** an explicit `=0` (which
  disables the check, previously a false-PASS) via a range check. pwquality
  remediation now works on Ubuntu (`config_set_dropin` creates the drop-in;
  plain `config_set` cannot create a new file, and the base file is absent on
  Ubuntu). **These change shipped RHEL cis/stig verdicts, strictly more
  correct** (only the `=0` / drop-in-hardened edges move).
- **`package-pam-installed` checked a non-existent `pam` apt package on Ubuntu.**
  The `when: apt` path now checks `libpam-runtime` (what CIS Ubuntu 5.3.1.1
  audits); the default (RHEL) path keeps `pam`.
- **`audit_rule_set` no longer silently writes a duplicate audit rule that
  breaks the audit ruleset load.** A rule whose audit *action* (a watch's
  path+perms, or a syscall signature) is already audited on the host from a
  different `rules.d` drop-in is now detected and refused (Success:false, with a
  detail naming the existing rule) rather than written. Writing a second drop-in
  for the same action collides at load ("Rule exists"), aborts the whole ruleset
  load, and drops the host out of immutable state at the next reboot, observed
  and fixed on a live RHEL 9.6 host. Detection scans the `rules.d` files (the
  reboot source) key-agnostically, because the kernel deduplicates on the action,
  not the `-k` key; reconciling the existing rule (accept-as-satisfied / relabel)
  is left to the operator.
- **Exact audit-rule matching, path/key/auid prefixes no longer false-match.**
  The audit matcher compared field tokens by substring, so `-F path=/usr/bin/su`
  matched a loaded `-F path=/usr/bin/sudo` (`su` is a prefix of `sudo`):
  `kensa check` would **false-PASS** the `su` control on a host that only audits
  `sudo`, and the new conflict guard would wrongly refuse the distinct `su` rule.
  It now compares whole `-F field=value` tokens, the `-k`/`key=` value, and
  `auid` tokens exactly (`auid>=1000` ≠ `auid>=10000`).

### Changed
- **Framework-divergent thresholds default to the stricter requirement; the
  operator loosens via `--var`.** Where CIS and STIG disagree on a shared rule's
  required value (e.g. pwquality `difok`: CIS ≥ 2 vs STIG ≥ 8; `unlock_time`:
  CIS `0` or ≥ 900 vs STIG exactly `0`), the shipped default is the stricter
  value, so a scan never false-PASSes either framework; a CIS operator running a
  looser value passes `--var` (e.g. `--var pam_pwquality_difok=2`). No
  per-framework branching lives in the rule; the variable is the knob.

### Security
- Bumped `golang.org/x/text` to v0.39.0 (GO-2026-5970).

## v0.7.6 (2026-07-11)

A security + coverage patch: a root-command-injection fix in the
`file_content` / `file_absent` handlers, the RHEL 10 STIG coverage campaign
(wave W6), and the rule-correctness fixes it surfaced. The frozen `api/` is
untouched, a drop-in bump for consumers. Every change was adversarial-panel-
reviewed and live-verified on the fleet.

### Security
- **Root command injection in the `file_content` and `file_absent` handlers
  (CVE-class, same as the v0.7.0 #184 `file_permissions` fix).** The
  `owner`/`group`/`mode` values were interpolated into `chown`/`chmod`
  unquoted on both the Apply and Rollback paths, so a rule or `--var` value
  such as `owner: "root; touch /tmp/x"` executed as root on the default agent
  remediate path. All nine sites now shell-quote the value (mirroring
  `file_permissions`); regression tests cover the shell and agent paths, and
  the fix was live-proven inert on a fleet host. Also hardens the
  `config_append` legacy-sed rollback path against a single-quote breakout.

### Added
- **RHEL 10 STIG (V1R1) coverage 35.0% → 97.2%** (152 → 422 of 434 controls).
  The remaining 12 uncovered controls are all GDM/graphical (dconf/gsettings),
  which need a graphical test host to verify. Delivered across panel-verified
  tranches (PRs #269–#311): package/mount/pam/sshd/audit cite-adds, plus
  net-new rules for execshield/NX, cron config ownership, NFS `sec=krb5`,
  the USBGuard rule policy, the root mail alias, TCP `omfwd` TLS encryption,
  fapolicyd deny-all enforcement, and the manual/judgment controls (disk
  encryption, CAC driver, PPSM, unauthorized accounts, IP tunnels).

### Fixed
- **`ssh-private-key-permissions` false-FAIL on hardened hosts.** The check
  required exactly `0640 root:ssh_keys` and wrongly failed a stricter, valid
  `0600 root:root` key (which both CIS and the STIG accept). Rewritten to the
  CIS coupled ownership/mode logic; provably leniency-only.
- **`auditd-log-storage-week` false-PASS proxy.** Replaced a `num_logs>=5`
  heuristic (decoupled from partition capacity) with the STIG's `df` check on
  the audit-log partition; a sub-10 GB partition is flagged for review rather
  than passed.
- **`auditd-audit-backlog-limit` over-strict match.** An exact match on `8192`
  wrongly failed a compliant larger value; now reads `/proc/cmdline` and
  requires `>= 8192`.
- **`pam-password-sha512` OR-mask.** A single multi-file grep passed when only
  one of system-auth/password-auth configured `sha512`; now requires both
  stacks (substack-aware).
- **`file_content` / whole-file rollback** and several corpus check-content
  correctness fixes (world-writable init files, tmpfiles rootfiles mode, audit
  failure action) surfaced and fixed during the campaign.

### Notes
- New `ENCRYPT_METHOD=SHA512` STIG rule is kept separate from the CIS
  `password-hashing-algorithm` rule (which accepts YESCRYPT), so a yescrypt
  host correctly passes CIS and fails the STIG, an intentional framework
  divergence, not a contradiction.

## v0.7.4 (2026-07-06)

An atomicity + verdict-correctness patch. Two founder-gated fixes, each
adversarial-panel-reviewed and live-verified on the fleet. Frozen `api/`
untouched, a drop-in bump for consumers. (v0.7.3 was not tagged: its planned
cross-rule-invariant-gate content shipped in v0.7.2.)

### Fixed

- **Byte-perfect rollback of newline-terminated files (#247).** Whole-file
  content captured over the shell transport was read as raw `cat` stdout, which
  the transport trims of its final newline, so a newline-terminated file was
  restored one byte short on rollback (a non-byte-perfect rollback). Fixed as a
  full class (11 handlers + bootguard) via a shared base64 capture + byte-exact
  decode, a fail-closed existence probe (a missing `base64` aborts capture rather
  than deleting the file), and a `printf '%s'` restore so content containing `%`
  or `\` restores verbatim. Six adversarial-panel rounds; live-proven byte-perfect
  on RHEL 9.6 and a `kensa-fuzz` real-host atomicity pass. (#264)
- **`service_state` / `service_enabled` false-FAIL on static units (Finding D).**
  A "must be enabled" control false-FAILed on socket/dependency-activated units
  with no `[Install]` section (e.g. `systemd-journald`, which reports `static` on
  RHEL) because the check matched the literal substring "enabled". Now `static`
  and `generated` satisfy an enabled requirement; `indirect`/`alias` correctly do
  not (they are not `[Install]`-enabled); the disabled direction is unchanged.
  Live-verified on RHEL 9.6. (#267)

## v0.7.2 (2026-07-06)

The atomicity and cross-rule-integrity patch on the v0.7.1 line. It closes the
two-human-review atomicity items deferred from v0.7.1, `rollback --start`
status persistence, the `audit_rule_set` shared-file clobber, and root-write
input hardening, adds a cross-rule duplicate-citation CI gate, and drains the
corpus ratchet allowlists to zero. The frozen `api/` surface is untouched: a
drop-in version bump for consumers.

### Added

- **Cross-rule duplicate-citation gate.** A catalog CI gate fails when one
  framework control is cited by more than one rule (grouped list-form rules are
  exempt by design), governed by a ratcheting allowlist that may only shrink. A
  companion check-vs-cite heuristic linter flags a rule whose citation subject
  domain never appears in what its check actually reads. Closes the between-rules
  blind spot behind the banner-rule dup and the cite/check bugs. (#249, #250)
- **`--allow-conflicts` strict mode.** Rule-conflict detection can now be made a
  hard error unless `--allow-conflicts` is passed; previously it warned on stderr
  and ran anyway. (#234)

### Changed

- **`audit_rule_set` merges into shared drop-ins instead of overwriting them.**
  Apply reads the shared persist file and merges this rule's lines in; Rollback
  removes only its own lines (deleting the file only when no managed lines
  remain). This fixes reboot-persistence loss when multiple audit rules share a
  CIS-convention drop-in (`50-privileged.rules`, `50-identity.rules`, …), the
  whole-file overwrite previously left only the last writer on disk. (#232)
- **Write-ahead journal cursor.** The engine journals per-step progress
  write-ahead of each mutation, adding step-level crash-recovery forensics. The
  cursor is forensic only, recovery stays cursor-independent (it compensates
  every captured pre-state in reverse regardless of the cursor). (#248)

### Fixed

- **`rollback --start` now persists rolled-back status.** A completed
  out-of-band rollback marks the transaction rolled-back (`status` +
  `rolled_back_at`), records a rollback event per step, and refreshes the owning
  session's counters so it stops showing as rollback-able, closing a
  double-rollback risk and a log that previously lied. (#231)
- **Corpus ratchet allowlists drained to zero.** The check-param, value-domain,
  and mechanism-param deferral lists are now empty, the underlying rule defects
  (broken checks, out-of-domain values, wrong param names) are fixed at the
  source rather than deferred. (#235–#239, #244)

### Security

- **Root-write input hardening.** `grub_parameter_set` values are allowlisted
  before reaching a root `sed`; the agent atomic-write paths reject newlines in a
  module name or sysctl value (config-file line injection). Both are root-write
  paths carrying a founder failure-mode analysis. (#241)
- **`kensa recover` shared-lock.** `recover` takes the shared side of the engine
  recover lock so out-of-band recovery cannot race a live `remediate`. (#245)

### Known limits

- The `audit_rule_set` netlink rule-LOAD success path is unit-covered but not
  yet live-proven, the test fleet has no mutable-audit host (RHEL is
  `enabled=2` immutable; the Ubuntu fleet has no auditd). Tracked as a v0.7.2
  live-validation residual.

## v0.7.1 (2026-07-02)

A security-hardening and coverage patch on the v0.7.0 line. The frozen `api/`
surface is untouched, a drop-in version bump for consumers. The headline is
credential redaction across the evidence and transaction-log surfaces; it also
adds supply-chain governance (a depguard direct-dependency allowlist and a
CycloneDX SBOM), takes CIS RHEL 9 coverage to 100%, and fixes a handful of
verdict and citation bugs surfaced by live testing.

The atomicity items originally scoped for this line, the `rollback --start`
status-persistence fix, the `audit_rule_set` shared-file clobber, and the
grub-value / newline input hardening, are deferred to v0.7.2, where they get
the two-human review and real-host atomicity tests they require.

### Security

- **Credential values are redacted before they reach the audit surfaces.**
  Fields whose names indicate a secret (`password`, `token`, `ssh_key`, `jwt`,
  and similar) are scrubbed to `"<redacted>"` in the signed evidence envelope
  and the transaction-log record. The signature is computed over the redacted
  content, so stored evidence carries no credential and still verifies. The
  rollback pre-state store is deliberately left intact; it is the restoration
  source, not an audit surface, so rollback still restores real values.
- **Supply-chain governance.** A `depguard` allowlist in `.golangci.yml`
  enforces the direct-dependency set: an import that is not on the allowlist
  fails the lint gate, and a test keeps the allowlist equal to `go.mod`'s direct
  dependencies. A new Tier-1 `system-supply-chain` spec is the audit trail.
- **CycloneDX SBOM on every release.** The pipeline emits
  `kensa_<version>_sbom.cdx.json` and lists it in the signed checksums file, so
  the existing cosign signature anchors it transitively.

### Added

- **CIS RHEL 9 coverage reaches 100%** (297/297 covered, 289 verified). The
  filesystem mount-option and SELinux controls plus the manual-tier controls
  (crypto policy, journald, rsyslog, services, audit config) were authored and
  live-verified on a RHEL 9.6 host; every new check gives a discriminating
  verdict. Cross-distro citations advanced CIS RHEL 8 and RHEL 10 in passing.
- **`make viewer`, `make status`, `make hooks`** developer targets, and a
  derived corpus count so adding a rule no longer requires editing hardcoded
  test assertions.

### Fixed

- **Three rule citations/checks surfaced by live testing.**
  `sudo-reauth-not-disabled` no longer false-FAILs on a compliant RHEL 8 host;
  the `ClientAliveInterval` citation moves from `ssh-client-alive-count-max` to
  `ssh-client-alive-interval`; and `auditd-enabled` gets its correct RHEL 8
  control in place of a mis-slotted RHEL 9 id.
- **`kensa history --help`** advertised `-S 7d`, a duration Go's parser
  rejects; the example now uses `168h`.

### Changed

- The `--var` value trust boundary is documented at the code site, and the four
  rule status labels (`manual`, `detection-only`, `rollback-safe`, `verified`
  with its check-vs-rollback-proven scope) are defined in the operator guide.

## v0.7.0 (2026-06-28)

The OpenWatch-GA line. It closes a root command-injection in the
`file_permissions` handler, repairs a class of checks that could never fail,
corrects the compliance-verdict surface (the framework control-ids a scan
reports), proves verified coverage and atomicity on real RHEL 8/9/10 hosts, and
adds CI gates that hold all of it correct. The frozen `api/` surface is
untouched. The root-RCE fix and the three rollback-handler changes (#182/#183/
#184) were live-proven on RHEL 9.6, byte-perfect remediate→rollback and, for
the RCE, the injection confirmed inert against the vulnerable control.

### Security

- **Root command injection in `file_permissions` fixed.** The handler spliced
  the `owner`, `group`, and `mode` rule values into `chown`/`chmod` unquoted on
  both the apply and rollback paths, so a crafted value in a rule could execute
  arbitrary commands as root during remediation. All three values are now
  shell-quoted, matching the already-quoted path and SELinux context, rule
  content is treated as untrusted input. (Present in v0.6.0; the headline fix of
  this line.)

### Added

- **rhel10 verified coverage**: a full read-only scan on a live RHEL 10.1 host
  records functional verifications, so every covered RHEL 10 STIG control
  (146/146) and CIS control (226/227) is now proven, not citation-only. RHEL 10
  was previously at 0% verified.
- **Grouped rules declare every control they satisfy** (schema v1.1 list form).
  One atomic file-permission or mount-option rule now carries all the STIG
  vuln-ids it satisfies on an OS (for example, owner, group, and mode of
  `/etc/passwd` are three controls, one rule), adding 57 grouped plus 17
  re-homed STIG controls across RHEL 8/9/10.
- **Two new rules**: `grub-init-on-free` (the `init_on_free=1` kernel parameter)
  and `ssh-x11-forwarding` (`X11Forwarding no`), closing coverage the citation
  cleanup surfaced.
- **CI consistency gate**: a test fails the build when any rule's cited STIG
  `stig_id` and `vuln_id` resolve to different controls, so the corrected
  citations cannot silently drift back.

- **`command` checks with an empty `expected_stdout` now assert no output.**
  Previously an explicitly-empty expected value skipped the output assertion
  entirely, so a `find … || true` / `grep … || true` check asserted only its
  (always-zero) exit code and could never FAIL, about 41 rules, including a HIGH
  control for blank passwords, were affected. A present-but-empty `expected_stdout`
  now requires the command to produce no output.
- **`sysctl_set` no longer clobbers sibling settings.** Multiple sysctl rules
  shared a single persist file and overwrote each other on apply; each key now
  writes its own drop-in, sorted to apply after any legacy combined file.
- **Find-based `file_permissions` rules now remediate.** 29 file-integrity rules
  that select files via `find` (no fixed `path`) previously errored at capture;
  they now apply and roll back atomically.

- **Corrected about 40 wrong STIG citations** inherited from the archived rule
  corpus. Affected rules cited an unrelated control (for example, the
  password-complexity rules cited chrony controls), so a scan reported the wrong
  framework control-id in `ScanResult.Outcomes[].FrameworkRefs`, in OSCAL export,
  and to embedders. The cited control now matches what each rule checks, verified
  against the vendored STIG source and live-run on RHEL 8/9/10.
- **Re-mapped 31 stale CIS citations** on RHEL 8/9/10 that referenced an older
  CIS benchmark's section numbers. Every cited CIS section now exists in the
  vendored benchmark version. The catalog drift gate enforces zero drift going
  forward.

### Changed

- The benchmark catalog now reports zero citation drift and zero
  `vuln_id`/`stig_id` inconsistency across every RHEL STIG and CIS benchmark.

## v0.6.0 (2026-06-23)

MINOR, the frozen `api/` surface gains additive crash-recovery types
(verified no breaking change). This line ships the **atomicity engine**: a
remediation is now a verified transaction that is durably journaled, re-measured
after apply, reversed on crash, and (on the agent path) funnelled through
kernel-atomic primitives behind a pre-commit rollback-completeness gate.

### Added

- **Crash-recovery intent journal + `kensa recover`** (#126/#127). Each
  transaction's intent + captured pre-state is written to a durable SQLite
  journal (fsync, `synchronous=FULL`) BEFORE any host mutation; an interrupted
  transaction is reverse-replayed to its pre-state by `kensa recover` (exclusive
  `recover.lock`). No state is left *permanently* half-applied.
- **Mandatory post-apply VALIDATE re-check** (#122) + **verdict-computed
  rollback status** (#121): the engine re-reads the host after apply and labels
  `committed` only on machine-verified success, `rolled_back` only on verified
  restoration.
- **Post-state recapture into the signed evidence envelope** (#125), the
  envelope carries a re-measured `PostStateBundle`.
- **Footprint pre-commit gate** (#133–#137): in agent mode the engine records
  every filesystem mutation an apply funnels and asserts `observed ⊆ captured`
  before commit, plus a pre-apply restorability probe that refuses to mutate a
  captured resource that is immutable (`chattr +i`).
- **Agent-mode kernel-IO** for runtime/file handlers (#107–#114, #130,
  #139/#140/#143/#144): `sysctl_set`, `mount_option_set`, `kernel_module_disable`,
  `audit_rule_set` (AUDIT netlink), `dconf_set`, the systemd service handlers,
  and `config_append` / `cron_job` / `pam_module_arg`. Each keeps a byte-identical
  shell fallback for the direct-SSH path.
- **`api/` (additive):** `JournalEntry`; `TransactionResult.RollbackResults`,
  `.HostUnchanged`, `.Decision`; `Transaction.Check`;
  `EvidenceEnvelope.RollbackResults`; `TransactionStatus` values `recovered`
  and `rollback_failed`.
- **Honest SKIP for GDM rules** (#138): a `dconf`/`gdm` capability gate so
  GNOME-display rules SKIP truthfully on servers without GDM; duplicate
  GDM-removed control reconciled (corpus 539 → 538).
- **Operator guide** completed: chapters 02–09 fully written and validated
  against the CLI, plus the mechanisms reference (10).

### Changed

- Runtime/file handlers are now **dual-path** (agent kernel-IO vs shell
  fallback); both write byte-identical files and record an identical pre-state,
  so capture/rollback are path-agnostic.
- `pam_module_arg` capture switched to **whole-file content** (byte-perfect
  rollback; legacy grep-snapshot pre-states still supported).
- The engine emits a per-phase `AUDIT_USER` record into auditd (best-effort,
  never fails a transaction).

### Fixed

- **Footprint Recorder now forwards `systemd.Transport` + `auditnl.AuditTransport`**
  (#141): a Phase-6 regression had silently routed the service and
  `audit_rule_set` handlers to their shell fallback on the agent path;
  compile-time assertions prevent recurrence.
- `pam_module_arg` / `cron_job` agent path now **preserves the existing file
  mode** instead of forcing 0644 (a non-0644 PAM include is no longer widened on
  apply or rollback).
- `kernelio` drop-in writes are create-or-replace (#115, live-caught); systemd
  helper invoked directly when the agent is already root (#116); service handlers
  fall back to shell when the helper cannot be invoked, not only when absent (#117).

### Security

- **Shell single-quote breakout** in the `sed` programs of `pam_module_arg` /
  `config_append` shell paths (pre-existing; SSH/agentless path only) fixed:
  the sed program is now `shellEscape`-wrapped.
- `mount_option_set` shell capture now `regexp.QuoteMeta`s the mount point
  (prevents wrong-fstab-line capture/rollback).
- Pre-apply restorability probe refuses to apply when a captured resource is
  immutable, a transaction whose rollback is impossible is refused, not
  committed unrollbackable.

> Known follow-ups tracked in `docs/roadmap/STATUS.md` (recover-vs-live-engine
> shared lock not yet wired; journal `cursor` write-ahead unwired).

## v0.5.2 (2026-06-19)

Closes a class of *silent* rule-engine drift: the rule schema, the
corpus, the check/remediation engine, and the validator could disagree
and a rule would still load and emit a confident-but-wrong compliance
verdict. This release converts each axis into a code-enforced gate that
fails CI on regression, fixes the one live-caught false verdict the new
gates exposed, and corrects a CLI-output mislabel. PATCH bump: all
changes are in `internal/`, `cmd/`, `specs/`, and `rules/`, the frozen
`api/` surface is untouched.

### Added

- **Check-method parameter contract (closed-world).** Every check
  method now declares the params it reads (`internal/check.CheckContracts`,
  the SSOT derived from the check implementations, not the prose schema);
  the rule validator rejects a check that declares a param the method
  never reads, so a rule's intent can no longer be silently dropped. A
  ratcheting allowlist tracks the remaining known-non-conforming corpus
  rules and may only shrink (#97).
- **Value-domain validation.** Param *values* are checked against their
  domain at rule load, comparator ∈ {`==`,`!=`,`<`,`<=`,`>`,`>=`},
  enum-valued params (apparmor/kernel_module/package state), and
  `config_set.separator`, rejecting out-of-domain values that previously
  loaded and misbehaved. Ratcheting allowlist (#98).
- **Comparator + first-class delimiter engine for value checks.**
  `config_value` and `sysctl_value` now accept an optional `comparator`
  (the six relational operators; numeric operands parsed as int64,
  non-numeric compares as non-compliant rather than erroring), and
  `config_value` accepts a first-class `delimiter` param. Both are now
  documented in `CANONICAL_RULE_SCHEMA_V1.md` §3.5.3 (regenerated from the
  contracts) with new §3.5.3.1 (comparator) and §3.5.3.2 (delimiter) (#100).
- **Full-spectrum check-behavior suite + schema/engine parity gate.** A
  fixture-driven suite (`rule_behavior_harness_test.go`) exercises each check
  against real temp files for
  pass/fail/edge cases (#101); a parity test parses the check dispatch
  switch from source and asserts it matches `CheckContracts` in both
  directions, so the contract can never silently drift from the
  implementation again (#102).

### Fixed

- **`config_value` with `delimiter: " "` now matches whitespace, not only
  a literal space.** RHEL `login.defs` is TAB-delimited (`PASS_WARN_AGE⇥7`),
  so the space-only match silently returned "not found" and produced a
  false FAIL on the login.defs class of rules, exactly the wrong-verdict
  failure these gates exist to catch (found by the live-fleet review, not
  static analysis). Extraction is now whitespace-aware for the `" "`
  delimiter, with TAB regression coverage (#103).
- **`--format jsonl` no longer mislabels skipped rules as errors.** The
  jsonl scan writer read the legacy `Transactions` surface, where a
  platform-gated or not-applicable rule is recorded as `errored` for
  back-compat; it now maps from the canonical `ScanResult.Outcomes`
  (`pass`/`fail`/`skipped`/`error`). A first-class `skipped` count is added
  and skips no longer inflate `errors`. Other formats are unchanged;
  confirmed no-impact for OpenWatch, which consumes `Outcomes` via the
  library path (#104).

### Changed

- `output-writer` spec bumped to v0.2.0: new constraint C-07 documents the
  jsonl writer reading the canonical `Outcomes` surface, superseding C-03's
  byte-stability guarantee for the jsonl writer only (all other formats
  remain byte-identical) (#104).

## v0.5.1 (2026-06-18)

Fixes a packaging gap that blocked external consumers (e.g. OpenWatch)
from running remediation through the public `pkg/kensa` API (issue #94).
PATCH bump: `pkg/kensa` packaging only; the frozen `api/` surface is
untouched.

### Fixed

- **`pkg/kensa.Default*().Remediate` / `.Rollback` now work for external
  importers.** The apply-mechanism handlers (`file_permissions`,
  `config_set`, `service_enabled`, …) self-register via `init()` and were
  pulled into a binary only by blank imports of `internal/handlers/*`,
  which an external module cannot import. So a consumer building a service
  via `DefaultWithTransportFactory` hit `preflight: mechanism
  "file_permissions" is not registered` before any host change. The
  `Default*` constructors now register the standard handlers
  automatically; an external consumer needs only to upgrade. Scanning was
  never affected.

### Added

- **`pkg/kensa/handlers`**: a public, blank-importable bundle that
  registers the standard apply handlers, for consumers composing a Kensa
  via `api.New{…}` directly: `import _ "github.com/Hanalyx/kensa/pkg/kensa/handlers"`.

### Changed

- The kensa CLI now sources its handler set from the same
  `pkg/kensa/handlers` bundle instead of its own import list, a single
  source of truth, so the CLI and external-consumer handler sets cannot
  diverge. A CI completeness test fails if any `internal/handlers/*`
  package is missing from the bundle, so this class of gap cannot recur
  for a future handler.

## v0.5.0 (2026-06-15)

Sudo-with-password support across the scan/remediate lifecycle. Reverses
the earlier "`sudo -n` only, no password fallback" design so Kensa serves
organizations running **either** passwordless sudo **or** sudo-with-password,
the latter common where "no NOPASSWD sudoers" is itself an
enforced CIS/STIG control. MINOR bump: additive `api/` field
(`HostConfig.SudoPassword`); the rest of the frozen `api/` surface is
untouched.

### Added

- **`api.HostConfig.SudoPassword`**: the password supplied to `sudo -S`
  for hosts whose sudoers policy is not NOPASSWD. Additive, backward-
  compatible: empty keeps the existing non-interactive `sudo -n` behavior.
  Held in memory only; fed to the target over the SSH session's stdin,
  never placed in argv and never captured into evidence/OSCAL.
- **`--sudo-password` flag** (and **`KENSA_SUDO_PASSWORD`** env fallback)
  on `detect`, `check`, `remediate`, `plan`, and `rollback`. Omitting the
  value prompts on the controlling TTY (like `--password`). Rejected with
  `--inventory` (the env var is the shared-fleet channel) and requires
  `--sudo`.
- Connect-time sudo probe now distinguishes "a password is required"
  (none supplied → configure NOPASSWD or pass a password) from "sudo
  password rejected" (supplied password wrong/expired), each with an
  actionable message.

### Changed

- The remote-command sudo wrap is now `sudo -S -p '' sh -c '…'` (password
  on stdin) when a sudo password is configured, and the unchanged
  `sudo -n sh -c '…'` otherwise. The `remediate` agent is spawned the same
  way; on a NOPASSWD host the password is dropped via a `sudo -n true`
  probe so it cannot corrupt the agent wire protocol. `SUDO_ASKPASS`/`-A`
  was deliberately not used, it requires an askpass helper on the target,
  incompatible with the agentless model.

### Security

- The sudo password is held in operator memory and transmitted only over
  the already-encrypted SSH session's stdin, never in argv (`/proc`-safe)
  and never in the recorded stdout/stderr that back `CheckEvidence`/OSCAL.
  `-p ''` keeps sudo's prompt off captured stderr. On a wrong password,
  sudo's auth-failure *text* (never the password) may appear in a check's
  stderr; the connect-time probe maps it to a clean error. See
  `docs/test_docs/security.md` limit #12.

## v0.4.3 (2026-06-14)

Public rule read model for catalog consumers, tranche 1 of the
OpenWatch read-model ask, scoped by the Kensa/OpenWatch ownership test
(publish the normalization Kensa owns; carry facts, not policy). PATCH
bump: the addition lives on `pkg/kensa`; the frozen `api/` surface is
untouched.

### Added

- **Public rule read model on `pkg/kensa`**: the normalized catalog
  projection an `api` consumer needs to render a rule browser without
  re-parsing the heterogeneous raw `references` map or loading the full
  `[]*api.Rule`:
  - `RuleFrameworkRefs(*api.Rule) []api.FrameworkRef`, the rule's
    framework references in the same normalized form the scanner puts on
    `ScanResult.Outcomes`, delegating to the existing
    `internal/mappings` normalization (no re-implementation, no drift
    from the canonical framework-id scheme).
  - `Framework` + `FrameworkFromID(id)` + `Frameworks(rules)`, a
    framework registry so consumers render labels/families consistently
    (`cis_rhel9` → `{Family:"cis", Version:"rhel9", Label:"CIS (RHEL 9)"}`)
    instead of hardcoding prefix strings; unknown frameworks degrade
    gracefully.
  - `RuleSummary` + `RuleToSummary` + `LoadRuleSummaries(dir, paths, vars)`
   , a lightweight catalog row (id/title/description/rationale/severity/
    category/tags/platforms/transactional + normalized framework refs +
    remediation summary), loaded via the existing `LoadRules` path.
  - `RemediationSummary` carries derivable **facts only**: `Available`,
    `Mechanisms`, `RestartsServices`, and `RebootBehavior`
    (`boot-param`/`none`). Per the Kensa/OpenWatch boundary it
    deliberately omits a remediation risk level (operator policy) and a
    blanket requires-reboot boolean (not derivable for change-specific
    cases). Spec `rule-read-model` (Tier 2). The frozen `api/` surface is
    untouched.

## v0.4.2 (2026-06-14)

Per-rule OSCAL export + an unmapped-rule conformance fix, prompted by the
OpenWatch team's per-rule-expansion question. PATCH bump: the addition
lives on `pkg/kensa` and the fix is in `internal/evidence`; the frozen
`api/` surface is untouched.

### Added

- **Per-rule OSCAL export on `pkg/kensa`**: `ExportOSCALOutcome` /
  `WriteOSCALOutcome` render a single `api.RuleOutcome` as its own valid
  one-finding OSCAL 1.0.6 AR document, preserving the parent scan's host
  context (HostID/Capabilities/Platform). The per-rule counterpart of
  `ExportOSCALScan`, for a UI that exports OSCAL from one expanded rule
  rather than the whole scan.

### Fixed

- **Unmapped rule produced invalid OSCAL.** A result with no
  framework-mapped control emitted an empty `include-controls`, which the
  OSCAL 1.0.6 schema rejects (`reviewed-controls` is required and a
  control-selection must select `include-all` or a non-empty
  `include-controls`). A whole-host scan never hit this (some rule is
  always mapped), but a single-rule document for an unmapped rule, the
  per-rule UI expansion, did. The exporter now falls back to OSCAL
  `include-all` when there are no control refs, on both the scan
  (`ExportOSCALScan`) and remediation (`ExportOSCAL`) paths.

## v0.4.1 (2026-06-14)

Public OSCAL export for `api` consumers. PATCH bump: the addition lives
on `pkg/kensa` (the public-but-not-frozen assembly layer); the frozen
`api/` surface is untouched. With v0.4.0's `RuleOutcome.Evidence`, this
makes the whole evidence-and-OSCAL feature reachable from outside the
CLI: `LoadRules → NewScanner → Scan → Outcomes → ExportOSCALScan` is now
entirely public for embedders (OpenWatch).

### Added

- **Public OSCAL export on `pkg/kensa`**: `ExportOSCALScan` /
  `WriteOSCALScan` (an `api.ScanResult` → OSCAL 1.0.6 Assessment
  Results) and `ExportOSCAL` / `WriteOSCAL` (a signed
  `api.EvidenceEnvelope` → OSCAL 1.0.6 AR). v0.4.0 shipped OSCAL export
  only through the CLI and `internal/evidence`, which an embedder cannot
  import; these thin wrappers lift it to the public-but-not-frozen
  assembly layer (where `LoadRules`/`NewScanner` live), completing the
  public chain `LoadRules → Scan → Outcomes → OSCAL` for consumers like
  OpenWatch. The frozen `api/` surface is untouched; byte production
  still lives in (and is conformance-gated by) `internal/evidence`. The
  scan-path export stays unsigned by design; the signature guarantee
  remains exclusive to the envelope path. Spec `oscal-public-export`
  (Tier 2).

## v0.4.0 (2026-06-13)

Native-evidence parity and OSCAL enrichment: a compliance **scan** now
produces reproducible, structured evidence, per-check command/output
proof, in two surfaces: a Kensa-native JSON document and a
standards-conformant OSCAL 1.0.6 Assessment Results document. MINOR
bump: the `api/` surface gains additive fields only; nothing is removed
or changed. Both schemas are vendored and validated in CI, and the
output was validated end-to-end against the live test fleet (RHEL
8.10/9.7, Ubuntu 24.04/26.04, full 539-rule corpus).

### Added

- **Structured per-check observation evidence on the scan path.**
  `api.RuleOutcome` gains `Evidence []api.CheckEvidence`, one
  `CheckEvidence` per command a rule's check executed, carrying the
  exact `Method`, `Command`, captured `Stdout`/`Stderr`, `ExitCode`, and
  the `Expected` value. This is the reproducible proof behind a verdict:
  an auditor can re-run the command and compare without re-running the
  scan. Captured via a recording transport that wraps the check
  transport, so none of the 24 check functions changed. Oversized output
  is truncated at a 64 KiB per-field cap and flagged (`Truncated`). (#74)
- **`-o evidence:PATH` on `kensa check`**: emits the Kensa-native
  evidence document (`schemas/kensa-evidence-v1.schema.json`): session +
  host context (hostname, detected platform, capabilities, effective
  variables) and one result per rule with its embedded `CheckEvidence`
  and framework refs, plus a pass/fail/skip summary. Full-file parity
  with the prior Python Kensa evidence shape. (#75)
- **`-o oscal:PATH` on `kensa check`**: renders the scan as an OSCAL
  1.0.6 Assessment Results document: one finding + observation per rule,
  the check evidence embedded as namespaced `relevant-evidence` props
  with the verbatim command in `remarks`, raw stdout carried as base64
  back-matter referenced by href, and framework refs as deduplicated
  control-id tokens. Unsigned by design (the signature guarantee remains
  exclusive to the remediation evidence-envelope path). (#77)
- **Host context on `api.ScanResult`**: `Capabilities CapabilitySet`
  and `Platform DetectedPlatform` (new `DetectedPlatform{Family,
  Version}` type), so a consumer records the exact capability/OS context
  a verdict was computed under without re-probing. (#75)
- **Vendored schemas + conformance gate**: the official NIST OSCAL
  1.0.6 Assessment Results schema and the `kensa-evidence-v1` schema are
  vendored, and a hard test gate validates every emitted document
  against OSCAL 1.0.6 (using a pure-Go validator that handles the
  schema's ECMA `\p{}` regex and draft-07 anchors). (#73, #76)

### Fixed

- **OSCAL 1.0.6 conformance gaps surfaced by the live test fleet** that
  the clean unit fixtures never exercised: a multi-line check command
  cannot live in an OSCAL prop value (single-line token), so it now goes
  to `relevant-evidence` remarks with prop values guarded; and NIST
  control-enhancement parentheses (`AU-5(2)`) are illegal in an OSCAL
  control-id token, now coerced to the dot-enhancement form (`AU-5.2`)
  on both the scan and remediation export paths. (#78)

## v0.3.2 (2026-06-12)

Public scanner construction with a caller-supplied transport. PATCH
bump: additions live on `pkg/kensa`; the frozen `api/` surface is
untouched. With v0.3.1's loader this completes the public consumer
chain: `LoadRules` → construct → `Scan` → `Outcomes`.

### Added

- **Public construction with a caller-supplied `TransportFactory`**
  (`pkg/kensa`), for embedders whose credential model the bundled
  on-disk-key ssh factory cannot serve (e.g. an orchestrator holding
  SSH credentials in memory only):
  - `kensa.NewScanner()`, the standard `api.ScannerBackend`, for
    scan-only composition via `api.New(Config{Scanner, TransportFactory})`;
    no engine, store, or signer is constructed. Stateless and safe for
    concurrent `Scan` calls sharing one instance. `Remediate` on such a
    construction errors (engine not wired), by design.
  - `kensa.DefaultWithTransportFactory(ctx, storePath, tf, engineOpts...)`
   , `Default`'s full wiring with the transport swapped for the
    caller's factory (nil rejected at construction). `Default` and
    `DefaultWithEngineOptions` are unchanged.

## v0.3.1 (2026-06-11)

Public rule loader for programs that import the `api` package. PATCH
bump: additions live on `pkg/kensa` (the public-but-not-frozen assembly
layer); the frozen `api/` surface is untouched.

### Added

- **`pkg/kensa` public rule-loader surface**: external consumers (e.g.
  OpenWatch) can now load the shipped corpus without copying rule files
  or re-implementing the loader:
  - `kensa.LoadRules(dir, paths, vars)`, corpus → `[]*api.Rule` ready
    for `Scan`/`Remediate`. Follows the CLI's path-resolution policy
    (explicit dir → explicit files → the `kensa-rules` package's
    installed corpus at `/usr/share/kensa/rules`), and substitutes
    `{{ name }}` rule templates against kensa's embedded defaults merged
    with the caller's `vars` (caller wins), the hook for
    operator-configured values. **Strict** by design: any unparseable
    file or undefined variable fails the load naming the file; nothing
    is skipped silently (deliberate divergence from the CLI's
    warn-and-skip directory walk).
  - `kensa.BuiltInVars()`, the embedded variable defaults (29 vars,
    STIG-strict), for rendering an operator configuration UI. The
    `rsyslog_remote_server`, `chrony_ntp_pool`, and `banner_text`
    defaults are organization-specific placeholders operators should
    always review.
  - `kensa.RuleVariables(dir)`, template variable → rule IDs using it,
    so operators can see what an override affects.

  Locked by spec `rule-public-loader`, including a production-corpus
  test: all 539 rules (the 23 `{{ var }}` templates included) load
  strictly with nil vars on built-in defaults alone.

### Documentation

- `docs/guide/04-scan-and-remediate.md` documents the v0.3.0 `SKIP`
  status (platform gating) for `check` and `remediate`.
- `docs/guide/07-integration.md` carries the api-consumer pointers:
  read verdicts from `ScanResult.Outcomes`; load rules via
  `kensa.LoadRules`; do not copy the rule files or re-implement the
  loader.

## v0.3.0 (2026-06-11)

Compliance-verdict API on `Scan`, platform gating for the standalone CLI,
and the param-contract fix that restores ~201 corpus rules whose handlers
read the wrong parameter names. MINOR bump: additive surface on the frozen
`api/` package (new types + a new `ScanResult` field; nothing existing
changed signature or semantics).

### Added

- **`api`: compliance-verdict surface on `Scan`**: `ScanResult` gains
  `Outcomes []RuleOutcome`, one per scanned rule in input order, each with
  a `ComplianceStatus` of `pass` / `fail` / `skipped` / `error`, the rule's
  severity, a human-readable detail, the error cause (iff `error`), and the
  rule's `FrameworkRefs` (CIS / NIST 800-53 / STIG, normalised from the <!-- doc-style: allow -->
  rule's References block) so a consumer attributes verdicts to frameworks
  without re-joining the corpus. This is the canonical compliance result;
  the check-only `Transactions` entries (whose `committed` / `rolled_back`
  statuses double as compliant / non-compliant) are retained unchanged for
  backward compatibility. (#62, #63)
- **Platform gating for `check` and `remediate`**: kensa now detects the
  host OS (`/etc/os-release`) and compares each rule's `platforms:` block
  (family + `min_version` / `max_version`) against it. A rule that does not
  apply to the host (e.g. a `rhel >= 9` control on a RHEL 8 host) is
  reported `SKIP` (with a "not applicable: host RHEL 8.10, rule targets
  rhel >=9" detail) instead of a misleading pass/fail, and on `remediate`
  its remediation is **never applied**. Rules with no `platforms:` block
  run everywhere; an undetectable host OS gates nothing. The live row
  stream renders a dim `SKIP` status and a `N skipped` tally entry. (#64)
- **Param-contract gate**: `internal/mechanism` is now the single source
  of truth for each mechanism's parameter contract
  (CANONICAL_RULE_SCHEMA_V1.md §3.5.4). The rule validator rejects
  remediation params that violate the contract (`kensa-validate` + CI),
  and an integration test decodes every corpus rule's params through its
  real handler with a ratcheting divergence ledger, now empty. (#50)

### Fixed

- **Seven handlers read parameter names that contradicted the canonical
  schema and the shipped corpus**, so ~201 corpus rules failed at the
  Capture phase instead of remediating. Each handler now decodes the
  schema's names (pre-state data shapes unchanged, so existing rollback
  records still restore): `config_set` reads `path` (was `file`) (#51);
  `config_set_dropin` composes `dir`+`file` (#52); `kernel_module_disable`
  reads `name` (was `module`) (#53); `pam_module_configure` reads
  `type`/`args` (was `module_type`/`options`) (#54); `audit_rule_set`
  reads absolute `persist_file` (was bare `rule_file`) (#55);
  `mount_option_set` reads the `options` list (was singular `option`)
  (#56); `cron_job` makes `name` optional and supports an absolute `file`
  path (#57). Verified end-to-end on a live host: previously-failing rules
  across these mechanisms now apply and roll back byte-perfectly.

### Changed

- **Scanning a host whose OS no rule targets now reports `SKIP` per rule**
  (e.g. the RHEL corpus against a non-RHEL host renders all-SKIP) rather
  than a wall of misleading FAIL/ERROR rows. This is the honest result:
  those rules do not apply to that host.
- Dependency refresh: `godbus/dbus` v5.2.2, `golang.org/x/sys` v0.46,
  `golang.org/x/term` v0.44, `modernc.org/sqlite` v1.52 (pure-Go SQLite,
  portability CI unchanged). (#58)

### Internal

- CI lint stack modernised: golangci-lint v1.64.8 → **v2.12.2** (native
  Go 1.26 support) with `golangci-lint-action` v9 and a `GOTOOLCHAIN`
  pin that prevents the linter from being built against an older Go
  (the root cause of a repo-wide SA5011 false-positive storm); the full
  staticcheck `S*`/`ST*`/`QF*` tiers are now enforced. Specter pinned at
  v0.13.2 in CI with annotation-strictness sync. (#49, #59, #60, #61)

## v0.2.3 (2026-06-08)

Live result-row streaming for the default human output, plus engine and
agent/transport fixes surfaced while building it. No machine-format or
`api/` contract changes.

### Added

- **Live result-row streaming for `kensa check` and `kensa remediate`**:
  the default text output now renders one aligned row per rule **as each
  rule completes**, in scan order, directly on stdout:
  `STATUS  SEVERITY  RULE-ID  DESCRIPTION [detail]`, under a `── Host ──`
  banner, ending with a tally. `check` shows `PASS` / `FAIL` / `ERROR`;
  `remediate` shows `PASS` (already compliant) / `FIXED` / `FAIL` /
  `ERROR`. Status and severity are colored when stdout is a terminal.
  Machine formats (`--format json`, `-o FILE`) are unchanged, still
  buffered and structured, never interleaved with rows.

### Changed

- **`kensa check`'s default text output is now an in-order live row
  stream** rather than a grouped, buffered end-of-scan report. The result
  rows are the canonical text rendering and go to stdout; there is no
  separate progress channel. Machine/`-o` output is unchanged.
- **`--sudo` fails fast with an actionable error when the SSH user lacks
  passwordless sudo.** kensa runs sudo non-interactively (`sudo -n`) on
  every path and has no password fallback by design; a one-time probe at
  connect now reports *"configure passwordless sudo … or drop --sudo"*
  instead of letting every remote command fail cryptically. A non-password
  sudo failure (e.g. user not in sudoers) is surfaced verbatim.

### Fixed

- **Engine event-bus panic**: `InMemoryEventBus.Publish` could send on a
  closed channel when a subscription's context was canceled concurrently,
  panicking a live transaction. Delivery and channel-close are now mutually
  exclusive (Tier-1 spec `engine-event-bus` with a regression test).
- **Server login banner leaking into agent-mode output**: `remediate` /
  `rollback` (agent mode) re-authenticate over a fresh ssh session whose
  stderr is forwarded to the operator; a server consent/login banner (e.g.
  a USG banner) leaked there. The agent ssh now passes `-o LogLevel=ERROR`
  to suppress the banner while preserving real ssh errors, matching
  `kensa check`.

## v0.2.2 (2026-06-05)

Supply-chain and service-handler hardening on top of v0.2.1. The
headline operator-facing change is that the package now provisions the
systemd-helper sudo escalation path itself; the rest is supply-chain
trust posture (a govulncheck gate that immediately paid for itself by
forcing two toolchain CVE bumps) and a new capability probe.

### Added

- **Sudoers fragment + `kensa` group, shipped by the package**: the
  rpm and deb now install `/etc/sudoers.d/kensa-systemd-helper` (mode
  `0440`, root-owned, registered as a config file) granting
  `%kensa ALL=(root) NOPASSWD: /usr/libexec/kensa-systemd-helper`, and
  `postinst` creates the `kensa` group **empty**. The service handlers
  (`service_enabled` / `_disabled` / `_masked`) previously required a
  manual sudoers step; the operator's remaining action shrinks to
  `usermod -aG kensa <user>`. The empty group means a fresh install
  grants the escalation to nobody. Spec `packaging-sudoers-helper`.
- **`pam_tally2` capability probe**: detects the legacy account-lockout
  module present on older Debian/Ubuntu (≤18.04) and RHEL 7, where
  `pam_faillock` is absent, so rules can gate a fallback.
- **Supply-chain CI gates**: a `govulncheck` vulnerability scan, a
  `go mod tidy` drift check, top-level `GOFLAGS=-mod=readonly`, a
  `detect-secrets` baseline + pre-commit hook, and Dependabot for the
  `gomod` and `github-actions` ecosystems.

### Changed

- **Go toolchain pinned to 1.26.4** via the `go.mod` `go` directive;
  building from source now requires Go 1.26.4+.
- **CI actions moved to their Node 24 majors**: `actions/checkout@v5`,
  `actions/setup-go@v6`, `actions/setup-python@v6`, ahead of GitHub's
  Node 20 removal. `setup-go` now installs the exact toolchain from
  `go.mod` (`go-version-file`).
- **Install guide** rewritten for the now-automatic service-handler
  setup and the Go 1.26.4 build requirement.

### Security

- The shipped `%kensa` NOPASSWD rule is **inert on install**: the group
  is created empty, and the post-install guard checks `/etc/group`
  directly rather than via `getent`, so a same-named directory
  (LDAP/NIS/SSSD) group cannot silently inherit the grant. The residual
  limit (`sudo`'s own `%kensa` resolution still consults nsswitch) is
  documented as an explicit install-time precondition.
- **Eight standard-library CVEs cleared.** The new govulncheck gate
  surfaced six stdlib advisories (fixed by the 1.26.3 bump) and then
  `GO-2026-5039` (net/textproto) + `GO-2026-5037` (crypto/x509), fixed
  by 1.26.4.
- CI now **asserts the sudoers fragment ships at `0440` root:root** in
  both the rpm and the deb on every build (owner drift would silently
  disable the rule).

### Fixed

- The secret-scan CI job no longer false-fails on `detect-secrets`
  baseline metadata churn, it uses the non-mutating `detect-secrets-hook`
  entrypoint, the same code path as the pre-commit hook.
- Removed a stray committed gitlink (`.claude/worktrees/...`) that made
  every `git checkout` emit a submodule warning.

## v0.2.1 (2026-05-28)

Packaging-UX hardening on top of v0.2.0's first signed packages. No
binary-behaviour change, every difference here is in the package <!-- doc-style: allow -->
metadata, install scripts, archive variants, and operator docs.

### Added

- **`KEYS` at repo root**: single canonical file holding both
  verification keys (Hanalyx LLC GPG public + Kensa cosign public) with
  inline `rpm --import` / `apt`-add / `cosign verify-blob` instructions
  as a fallback if the install guide is unreachable. Operators can
  point `rpm --import` straight at the raw GitHub URL.
- **`kensa_<v>_linux_<arch>_with-rules.tar.gz`**: second per-arch
  tarball variant carrying the full 539-rule corpus next to the
  binaries + LICENSE + KEYS. Single-download air-gap path called out
  in CLAUDE.md's packaging plan. Topic-dir layout preserved
  (`rules/<topic>/<rule>.yml`) so it matches the `kensa-rules`
  package's installed tree.
- **`packaging/postinst.sh`**: POSIX `/bin/sh` script wired into the
  `kensa` rpm and deb. Surfaces a warning when `/usr/share/kensa/rules`
  is empty after install with explicit next-step commands (install
  `kensa-rules` or pass `--rules-dir`). No network access, no signature
  re-verification. Fedora packaging guidelines forbid the former and
  the latter belongs to dnf/apt's existing trust chain.
- **`docs/guide/01-install.md` rewritten** for the packaged-release
  reality: signed-key import is Step 1, three install paths (dnf, apt,
  air-gap tarball), explicit verify with `cosign verify-blob` +
  `sha256sum -c` for the air-gap flow, and build-from-source kept as
  the contributors' path. Version references bumped 0.1.0 → 0.2.1.

### Changed

- **`kensa` rpm + deb now `Recommends: kensa-rules`**: `dnf install
  kensa` / `apt install kensa` alone pulls the corpus by default.
  Operator can opt out with `--setopt=install_weak_deps=False` (rpm)
  or `--no-install-recommends` (apt) if they bring their own corpus
  via `--rules-dir`.

### Internal

- Goreleaser bumped one notch on the second `archives:` entry:
  the `kensa-with-rules` ID adds `KEYS` to the bundled file list.
- The release-snapshot CI smoke job now produces 11 artifacts (was 9):
  the two `with-rules` tarballs added a binary-tarball variant per arch.

### Not changed

- The kensa CLI itself is byte-identical to v0.2.0 (same source, same
  build flags). The release is metadata + scripts + docs only.
- No `api/` change.
- All signing posture (GPG-signed rpm/deb + cosign-signed checksums)
  preserved from v0.2.0.

### Known follow-ups

- File the nfpm `gnu-dummy` subkey-decrypt bug upstream
  (`goreleaser/nfpm` `internal/sign/pgp.go:readSigningKey`). Once
  fixed, the GitHub `GPG_PRIVATE_KEY` secret can go back to a
  subkey-only export (smaller blast radius than the current full
  encrypted master+subkey).
- v0.3.x: ship the kensa-systemd-helper sudoers fragment in the rpm
  (`%files /etc/sudoers.d/kensa-systemd-helper`) so the manual step
  in `docs/guide/01-install.md` § "Service handlers" disappears.

## v0.2.0 (2026-05-28)

First "real" packaged release. Operators can now install kensa via
`dnf install kensa kensa-rules` (rpm) or
`apt install ./kensa_0.2.0_linux_amd64.deb ./kensa-rules_0.2.0_noarch.deb`
(deb) and run `kensa check <host>` with no flags, the default-path
fallback (this release) picks up the corpus from
`/usr/share/kensa/rules` automatically.

Also lands the full grub deadman guard (set + remove paths), the
`grub_parameter_set` and `grub_parameter_remove` handlers wired through
it, the first operator-guide chapter, and the supporting plumbing.

### Added

#### Packaging
- `LICENSE` at repo root: Business Source License 1.1 (→ Apache 2.0 on
  2029-01-01); same terms as the archived Python kensa. Required by
  rpm/deb metadata.
- `kensa` rpm + deb (amd64, arm64), installs `/usr/bin/{kensa,
  kensa-validate, kensa-keygen}` + `/usr/libexec/kensa-systemd-helper`
  + `/usr/share/doc/kensa/{LICENSE,README,CHANGELOG}`. Signed with the
  Hanalyx GPG key.
- `kensa-rules` noarch rpm + deb, installs the 539-rule corpus to
  `/usr/share/kensa/rules`. Updates independent of the binary release.
  Signed with the Hanalyx GPG key.
- `kensa_<version>_linux_<arch>.tar.gz`, air-gapped install bundle for
  amd64 + arm64 (all 4 binaries + LICENSE + docs).
- `kensa_<version>_checksums.sha256`, sha256 over the full artifact
  set. cosign-signed.
- `.goreleaser.yaml` + tag-triggered `.github/workflows/release.yml`:
  hard-fails if any of GPG_PRIVATE_KEY, GPG_PASSPHRASE,
  COSIGN_PRIVATE_KEY, COSIGN_PASSWORD secrets is missing (no silent
  unsigned ship). Snapshot smoke job in `ci.yml` exercises the same
  pipeline on every PR.

#### Rules
- `rules/`, vendored the 539 SCAP-derived rules from the archived
  Python kensa (`/home/rracine/hanalyx/kensa.archive/rules`),
  byte-identical to source. Eight topic dirs (`access-control` 129,
  `audit` 101, `filesystem` 73, `kernel` 22, `logging` 14, `network`
  23, `services` 107, `system` 70). 2.2 MB. The archive is frozen;
  rule edits land via PR here going forward. `rules/README.md`
  documents layout, validate workflow, and provenance.
- `internal/rules.Resolve`, default-path resolution for `--rules-dir`.
  Explicit `--rules-dir` still wins; positional rule YAML paths alone
  skip the walk; when neither is given the CLI falls back to
  `/usr/share/kensa/rules` (where `kensa-rules` installs); when that
  path also doesn't exist the loader surfaces a usage error naming all
  three fix paths. Specced as `rule-default-path-resolution` v0.1.0;
  `cli-rule-flag` bumped to v0.2.0.

#### Grub deadman guard
- `internal/bootguard/` (PR #15): Option-B one-shot trial entry +
  saved-default auto-fallback for grub parameter changes. RHEL/BLS
  via `grubby --copy-default`; Ubuntu legacy via `/etc/grub.d/11_kensa_bootguard`
  + `update-grub`. Confirm unit installed at arm time; healthy boot
  promotes onto the default, failed boot auto-reverts. Specs:
  `bootguard-{capture,arm-gate,allowlist,oneshot,confirm}`.
- `internal/handlers/grubparameterset`, replaces direct
  `GRUB_CMDLINE_LINUX` editing with `bootguard.ArmOneshot`. Refuses
  off-allowlist keys + non-armable hosts. PENDING until reboot.
- `internal/handlers/grubparameterremove` (PR #21), same flow for
  REMOVAL via `bootguard.ArmOneshotRemove`. `bootguard-oneshot` bumped
  to v0.4.0 (C-07/C-08, AC-08..AC-11); `bootguard-confirm` v0.5.0.
- Verified end-to-end on real RHEL 9.7 (.213) and Ubuntu 24.04 (.249)
  with the destructive reboot matrix.

#### Docs
- `docs/guide/01-install.md` (PR #12), first real operator-guide
  chapter.

### Changed
- `cli-rule-flag` C-04 + AC-04, now acknowledge the default-path
  fallback layer and the three-fix-paths error wording.

### Internal
- `.golangci.yml`, extended the existing `internal/` godot exclusion
  to `cmd/` (same rationale: Go's identifier-first convention conflicts
  with `capital: true`).

## v0.1.1 (2026-05-27)

First tag carrying the ratified Kensa/OpenWatch boundary, so OpenWatch can
pin a kensa with the agreed `api/` surface. No `api/` contract change since
v0.1.0, the public Go API is identical; this is a documentation +
internal-quality release.

### Changed

- `api/` event-stream godoc (`EventKind`) corrected to the ratified
  Kensa/OpenWatch boundary: OpenWatch owns liveness / heartbeat / drift;
  Kensa emits the shared event vocabulary (`transaction_started`,
  `committed`, `rolled_back`, `drift_detected`, `heartbeat_pulse`,
  `deadman_timer_armed` / `_fired`). Godoc only; the types are unchanged.

### Internal

- Spec-driven tests added for 10 previously-untested handlers.
- Code comments scrubbed of planning labels (e.g. roadmap phase / option
  names) per the new "Comments" section of `CONTRIBUTING.md`; a
  `make comment-lint` check guards new comments.

## v0.1.0 (2026-05-14) (Sentinel)

First versioned release on the renamed repository (formerly
`Hanalyx/kensa-go`, now `Hanalyx/kensa` after the Python kensa was
archived). The 0.1.0 line is the development phase: the public
`api/` Go package is held to v1 semver for OpenWatch's consumption,
and the rest of the surface may change between MINOR versions with
one release of deprecation warning. See
[`VERSIONING_PLAN.md`](VERSIONING_PLAN.md) for the full release
contract.

### Added

- **VERSION file at the repo root** as the single source of truth for
  the version string. All five binaries (`kensa`, `kensa-fuzz`,
  `kensa-validate`, `kensa-keygen`, `kensa-systemd-helper`) read it
  via `-ldflags "-X main.version=$(cat VERSION)"` and report `0.1.0`
  from `--version` / `-V`.
- **`VERSIONING_PLAN.md`** documenting SemVer 2.0.0 discipline,
  codename Sentinel (guardianship theme), atomicity-contract changes
  as always-MAJOR, and the frozen `api/` v1 contract.
- **`docs/guide/`** operator manual skeleton: index plus nine chapter
  stubs (install, quickstart, concepts, scan-and-remediate,
  rollback-and-history, rule-authoring, integration, troubleshooting,
  reference). Content lands in subsequent releases.

### Changed

- **Module path**: `github.com/Hanalyx/kensa-go` →
  `github.com/Hanalyx/kensa`. GitHub keeps a URL redirect from the
  old path so existing `go get` continues to resolve, but consumers
  should migrate when convenient. Re-run `go mod tidy` after bumping.
- **`docs/man/` → top-level `man/`.** The manpage source
  (`gen-manpage.go`) is real Go code and `kensa.1` ships in the RPM;
  it doesn't belong under `docs/`. Makefile, specter.yaml, and CI
  paths updated.
- **`docs/*` is now gitignored except `docs/guide/`.** Internal
  working notes (vision, roadmap, foundation contracts, coordination,
  AI session logs, founder release sign-off) stay locally as
  untracked working material. The published documentation surface is
  the operator guide.
- **README rewritten** to operator-facing voice per the new
  documentation style guide: runnable example up top, guarantees
  stated as facts (no marketing language), portability and atomicity
  contract as compact tables, explicit pre-1.0 callouts so today's
  reader knows what works (`make build` + `--rules-dir <local-path>`)
  versus the documented v1.0 ship state.

### Security

- **Kernel-primitive deadman timer for control-channel-
  sensitive remediation (Phase 3 P-011/D-001..D-006).** The
  deadman timer, the safety net that rolls back a
  half-applied rule if the controller-target SSH connection
  drops mid-Apply, now uses kernel primitives instead of
  `at(1)`/`systemd-run` scheduled shell scripts when running
  in agent mode. The new architecture:
  - `timerfd(CLOCK_BOOTTIME)`: counts elapsed seconds INCLUDING
    system suspend. A laptop or VM suspended mid-Apply
    resumes with the correct deadline (the old `at(1)` path
    fired late or not at all because wall-clock-based
    scheduling missed the suspended interval).
  - `pidfd_open(getppid(), 0)`: race-free SSH-parent-death
    detection in <200ms. The old path had no equivalent:
    it relied on the scheduler firing on its own deadline,
    with second-granularity latency.
  - `signalfd` for SIGTERM (via `signal.Notify` + self-pipe
    forwarder, the Go-runtime-friendly equivalent).
  - `epoll_wait` single-thread event loop integrating all
    three.

  RHEL 8 kernels (<5.3) lack `pidfd_open`; the agent probes
  at startup and falls back to
  `prctl(PR_SET_PDEATHSIG, SIGKILL)`, the kernel SIGKILLs
  the agent on parent death (rollback doesn't fire under
  SIGKILL, accepted risk per Q3.a; the agent at least
  doesn't linger orphaned).

  **Direct-SSH mode retains the shell-based path** (opt-in via
  `KENSA_NO_AGENT=1`) for environments where agent bootstrap
  isn't viable. It does NOT gain suspend-resistance or
  clock-jump-immunity, those properties require the
  in-process agent-side primitives.

- **Kernel-atomic file operations under agent mode (Phase 2,
  fix/phase-2-rework drop + P-011 default flip).** For the
  file-touching capturable handlers, `file_content`,
  `file_absent`, `config_set`, `config_set_dropin`, kensa now
  delivers literal kernel-primitive atomicity when remediation
  runs in agent mode (the default; opt-out via
  `KENSA_NO_AGENT=1`). The primitives:
  - `AtomicWrite` (new files): `O_TMPFILE` + `linkat` via
    `/proc/self/fd/<N>`, partially-written bytes are never
    visible as a half-named file in the directory.
  - `AtomicReplace` (existing files): `renameat2(RENAME_EXCHANGE)`
    for symmetric old↔new swap, with `renameat` rename-into-
    place fallback for filesystems that don't support the
    flag (kernel <3.15, NFS, vfat, some overlayfs).
  - `AtomicRemove`: `unlinkat` + parent-dir `fsync`.
  - Every primitive issues a parent-directory `fsync` barrier so
    the directory entry persists across crashes.

  **Direct-SSH mode is preserved as an explicit opt-out.**
  Operators who set `KENSA_NO_AGENT=1` get the shell-pipeline
  best-effort semantics for these mechanisms, intended for
  environments where agent bootstrap is not viable (noexec
  /tmp, locked-down SSH user, etc.). The `kensa remediate` CLI
  prints a one-line stderr disclosure on every run
  ("agent mode (default), kernel-atomic primitives" or
  "direct-SSH mode (KENSA_NO_AGENT=1), shell-pipeline
  best-effort; unset KENSA_NO_AGENT for kernel-atomic") so
  audit reviewers see the basis without reading the source.

- **Typed `ErrParentDirMissing`.** Returned by all three
  primitives when the parent directory of the target doesn't
  exist (or an intermediate component is missing). Replaces
  the previous generic "open intermediate" wrap. Operators
  hitting this error get a clear pointer to the missing
  component name.

- **Symlink-traversal refusal.** The fsatomic primitives walk
  the target path component-by-component with `O_NOFOLLOW` and
  refuse to operate if any component (including the base) is a
  symlink. An attacker who plants
  `/etc/sudoers.d/99-foo → /etc/passwd` cannot use kensa to
  rewrite the symlink target; the operation fails with a
  typed `ErrSymlinkInPath` error and the original target is
  unmodified. Rules that legitimately want to target a symlink
  must pass the resolved path; today's corpus has none.

- **Path-traversal defense.** Every file-touching handler
  rejects rule-supplied paths that are relative or contain
  `..` segments after `filepath.Clean`. Closes the previously-
  undefended direct-SSH shell path where
  `path: "../../etc/shadow"` would have been honored.

- **`renameat2` probe is per-filesystem, not global.** The
  RENAME_EXCHANGE support probe caches by `st_dev` so a
  heterogeneous mount layout (ext4 + NFS + xfs, typical on
  federal hosts) cannot poison the cache. First observation
  of an unsupported filesystem emits a one-time stderr
  warning to the operator.

### Fixed

- **Mode preservation across re-Apply (P0-A from the
  post-merge correctness review).** When a rule omits the
  `mode` parameter and the target file exists, `file_content`
  and `config_set_dropin` now preserve the file's current
  mode bits instead of silently widening to `0o644`. Matches
  `printf > file` shell semantics. A file previously
  tightened to `0o600` (e.g., one containing secrets) is no
  longer widened on re-Apply.

- **setuid/setgid/sticky bit preservation in `config_set`.**
  The Apply and Rollback paths previously used
  `info.Mode().Perm()` which silently dropped the special
  bits. `config_set` now uses `fsatomic.FileModeBits` which
  preserves all 12 Unix mode bits. `sed -i` preserves all 12;
  kensa now matches.

- **`config_set` regex char-class divergence on CRLF files.**
  The Go `[[:space:]]` class matches `\t\n\v\f\r ` but `sed
  -E` with `LC_ALL=C` matches only `\t `, divergence on
  CRLF-line-ending files. The regex now spells the class as
  `[\t ]`, byte-equivalent to sed.

- **Rollback no longer silently defaults missing captured
  mode to `0o644`.** A `file_content` or `file_absent`
  rollback with an empty captured `mode` (indicating a
  Capture bug) now fails loudly rather than widening
  permissions on the restored file. Operator is instructed
  to re-run capture.

### Changed

- **`api.AtomicTransport` moved to
  `internal/agent/fsatomic.Transport`.** The capability
  interface previously lived in `api/` but atomicity is an
  agent-side concern that external `api.Transport`
  implementers (OpenWatch) are not expected to provide.
  Moving it to `internal/agent/fsatomic` prevents the
  `api/` surface from growing to 6+ sibling capability
  interfaces by Phase 7. Public consumers should not be
  affected; OpenWatch does not type-assert this interface.
  See `internal/agent/fsatomic/transport.go` for the new
  location.

### Breaking changes

- **Agent-mode is now the default for `kensa remediate` (P-011).**
  The `KENSA_USE_AGENT=1` env-var (opt-in) is replaced by
  `KENSA_NO_AGENT=1` (opt-out). Operators scripting against the
  old sense must invert the check OR drop the env-var entirely
  to get the new default behavior. Rationale (Q1.c ratified
  2026-05-12): kensa is pre-production; the kernel-atomic
  path is the safer default. Direct-SSH stays available for
  hosts where agent bootstrap is not viable. No deprecation
  period, kensa is pre-1.0.

- **CLI Phase 3 short-letter table reconciliation (C-024).** Four
  short letters are reassigned to align with `Python kensa` parity.
  Operators scripting kensa with the old short forms must migrate
  before upgrade. Long forms are unchanged; only the short letters move.

  | Flag | Old short | New short | Migration |
  |---|---|---|---|
  | `--port` | `-p` | `-P` | use `--port` long form, or `-P` |
  | `--sudo` | `-s` | (none) | use `--sudo` long form |
  | `--txn` | `-t` | `-T` | use `--txn` long form, or `-T` |
  | `--format` | `-f` | (none) | `--format` already deprecated; use `-o`/`--output` |

  The freed short letters (`-p`, `-s`, `-t`, `-f`) are reserved for
  Phase 3 deliverables: `--password` (C-026), `--severity` (C-030),
  `--tag` (C-031), `--framework` (C-033). Operators using the old
  short forms after upgrade get pflag's "unknown shorthand" error
  (exit code 2). No deprecation period, kensa is pre-1.0 and
  the migration doc explicitly notes Python kensa has no production
  users to migrate.

### Added

- `-o, --output FORMAT[:PATH]` (repeatable) on `kensa detect`,
  `kensa check`, and `kensa remediate` (C-019). Operators can
  dispatch one in-memory result to multiple destinations
  concurrently:
  ```
  kensa check -H prod-01 -u admin --sudo \
      -o json -o csv:results.csv -o pdf:report.pdf
  ```
  Supported formats: `text`, `json`, `jsonl`, `csv`, `pdf`,
  `evidence`, `oscal`, `markdown`. Not every format applies to
  every payload type, `oscal`/`evidence` are remediation-only;
  `pdf`/`text`/`csv` apply to scan and remediation;
  `jsonl` is scan-only. Specifying an unsupported format
  returns exit code 2 (usage error) with a clear message.

- `-q, --quiet` flag on body-emitting subcommands (C-018).
  Suppresses default human-readable output to stdout. Errors
  and warnings still emit on stderr; exit codes (0/1/2) are
  unchanged. Pairs naturally with `-o FILE` for CI scripts:
  `kensa check --quiet -o json:results.json`.

- CSV serializer (C-013) registered for scan, remediation, and
  history result types. RFC 4180-compliant escaping via
  `encoding/csv`.

- PDF serializer (C-015) using `maroto v2` (MIT, pure Go, no
  cgo). Registered for scan and remediation; produces operator
  triage / handoff PDFs (NOT audit-grade evidence, that's the
  signed envelope output from `--output evidence:PATH`).

- OSCAL Assessment Results serializer wired through `-o`
  (C-016). Equivalent to the legacy `--oscal` flag (which is
  now deprecated).

- Evidence-envelope JSON serializer wired through `-o` (C-017).
  Each transaction's signed `*api.EvidenceEnvelope` emits as an
  independently-verifiable JSON document. Pre-M7, signatures
  are empty bytes; the wire shape is final.

- **Session model + session-aware subcommands (CLI Phase 4,
  C-039 .. C-050).** SQLite migration 2 introduces a `sessions`
  table that groups transactions from one CLI invocation.
  Twelve new operator-facing surfaces:

  - `kensa migrate` (C-040), applies pending schema
    migrations; backfills synthetic sessions for pre-Phase-4
    transactions. Idempotent.
  - `kensa check --store` (C-041), persists a check run as a
    session + transactions in the SQLite log. Default off
    (check is read-only by convention).
  - `kensa history --stats` (C-042), aggregate counts by
    session / transaction / status / severity / host. Works
    with `--host` and `--since` filters.
  - `kensa history --prune DAYS` (C-043), destructive
    cleanup. Deletes sessions older than N days plus the
    cascade (transactions, steps, pre_states, framework_refs,
    rollback_events). Requires `--force` for non-interactive
    runs; otherwise prompts on TTY.
  - `kensa mechanisms` (C-044), canonical name for the
    handler-mechanism listing. `kensa coverage` is a
    deprecated alias (see Changed section below).
  - `kensa coverage --framework FRAMEWORK --rules-dir DIR`
    (C-045), framework control coverage report. Numerator
    only (controls referenced); denominator (controls in
    framework) is a future deliverable.
  - `kensa list frameworks` (C-046), list framework_ids in
    the loaded corpus with control + rule counts.
  - `kensa list sessions` (C-048), surface session UUIDs
    from the transaction store for use with `kensa diff` and
    `kensa rollback --start`.
  - `kensa info` (C-047), multi-criteria rule/control
    lookup. Four modes: `--rule R`, `--control FRAMEWORK:ID`,
    `--list-controls/-L FRAMEWORK`, positional `QUERY`. All
    pairwise mutually exclusive. Filters: `--cis` / `--stig`
    / `--nist` / `--rhel`.
  - `kensa diff SESSION1 SESSION2` (C-048), per-rule drift
    report between two stored sessions. SESSION1 is "before";
    SESSION2 is "after" (git-diff convention). `--show-
    unchanged` includes the unchanged section in text output.
  - `kensa rollback --list / --info SESSION_ID / --start
    SESSION_ID / --detail` (C-049), session-aware rollback.
    `--list` and `--info` are read-only; `--start` executes
    bulk rollback with a hostname guard. Legacy `--txn UUID`
    form preserved for surgical single-txn rollback. Only
    sessions created by `kensa remediate` are rollback-able
    (check sessions have no captured pre-state to revert).

- **Phase 5a operator surfaces (C-051 .. C-056).**
  - `--format jsonl` on `kensa history` (C-051), `kensa list
    sessions` (C-052), and `kensa info QUERY` (C-052). One
    compact JSON object per line, natural for piping into
    Splunk / ELK / Loki. Document-shaped modes (history's
    --aggregate / --stats / --txn; info's --rule / --control
    / --list-controls) reject `--format jsonl` with usage
    error pointing at `--format json`.
  - `kensa agent --stdio` placeholder (C-054), reserves the
    subcommand name in v1.0. Exits 1 with "planned for v1.1
    with the kernel-primitive migration (Track L Phase 1)";
    `kensa agent --help` discloses the planned wire-protocol
    direction so consumers can write integration code today.
  - `kensa(1)` Unix manpage (C-055). Hand-written wrapper
    + generated flag body. `make manpage` produces
    `dist/kensa.1`; `make manpage-check` is the drift gate
    for CI. Source-of-truth committed at `man/kensa.1`.

### Changed

- `kensa history` paginated output trailer ("N of M transactions
  shown") now goes to stderr when `--format` is anything other
  than `text` (e.g., `json`, `csv`) so the trailer doesn't
  corrupt row-oriented formats. The `text` format still emits
  the trailer on stdout for human readability.

- `kensa coverage` → renamed to `kensa mechanisms` (C-044). The
  canonical name for the handler-mechanism listing is now
  `kensa mechanisms`. The `coverage` name remains a working
  alias today and emits a stderr warning explaining the
  upcoming v0.2 repurpose. **The `coverage` name is NOT being
  removed; it is being repurposed in v0.2 to report framework
  control coverage** (a different feature). Migrate scripts to
  `mechanisms` to preserve current output across the upgrade.
  Suppress the warning in pre-migrated CI with
  `KENSA_NO_REPURPOSE_WARNINGS=1` (a SEPARATE knob from the
  `KENSA_NO_DEPRECATION_WARNINGS` flag-rename switch, the
  semantic-flip warning is categorically louder).

### Deprecated

- `--format` / `-f` on `detect`, `check`, and `remediate`
  (C-020). Emits a one-line stderr warning when used. Use
  `--output` / `-o` instead. **Will be removed in v0.2.**

- `--oscal` on `remediate` (C-020). Emits a one-line stderr
  warning when used. Use `--output oscal:PATH` instead.
  **Will be removed in v0.2.**

  Migration:
  ```
  # before
  kensa check ... --format json
  kensa remediate ... --format json --oscal /tmp/asmt.json

  # after
  kensa check ... -o json
  kensa remediate ... -o json -o oscal:/tmp/asmt.json
  ```

  The deprecation warnings always emit on stderr regardless of
  `--quiet` so operators can't accidentally silence the
  migration signal.

  Operators who have planned the migration but can't migrate
  immediately can silence the warnings with the env var
  `KENSA_NO_DEPRECATION_WARNINGS=1` (exact match on "1"). Use
  `2>/dev/null` would silence real errors too; the env var is
  the targeted opt-out. NOT a substitute for migrating, the
  flags will still be removed in v0.2 regardless of whether
  the warning was visible.

### Fixed

- `kensa history --format csv` no longer corrupts the CSV file
  with a trailing pagination summary (the summary now goes to
  stderr instead of being mixed into stdout).

- `kensa remediate --oscal /path` no longer creates a 0-byte
  file when no transaction produced an envelope; the file is
  not created and a stderr line explains why.

- Long SCAP-style rule IDs in PDF reports (`xccdf_org.ssgproject.
  content_rule_…` 75-95 chars) wrap with character-level breaks
  instead of overflowing into adjacent table columns.
