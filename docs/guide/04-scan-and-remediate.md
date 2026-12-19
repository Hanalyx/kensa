# 04 · Scan and remediate

_Applies to: Kensa v0.9.0. Last updated 2026-08-03._

Two commands do the work: `kensa check` reads a host and reports
compliance without touching it, and `kensa remediate` applies the
failing rules as atomic transactions. They share the same target,
rule-selection, and output flags, so most of this chapter applies to
both; the differences are called out where they matter.

- [`check`: read-only compliance](#check-read-only-compliance)
- [`remediate`: apply failing rules](#remediate-apply-failing-rules)
- [Choosing a target](#choosing-a-target)
- [Selecting rules](#selecting-rules)
- [Privilege: sudo](#privilege-sudo)
- [Live result rows](#live-result-rows-default-text-output)
- [Outcomes: pass, fail, skipped, error](#outcomes-pass-fail-skipped-error)
- [Platform gating](#platform-gating)
- [Output formats](#output-formats)
- [Agent mode](#agent-mode)

---

## `check`: read-only compliance

```bash
kensa check -H rhel9-host.example.com -u admin --sudo -r ./rules
```

`check` evaluates each rule's check method against the host and prints a
verdict per rule. It changes nothing: no apply, no transaction, no
rollback. By default it does not even write to the SQLite store; pass
`--store` if you want the scan persisted as a session you can later
`diff` or feed to `rollback --list`.

`check` is the only scan command that accepts an **inventory** for
multi-host runs (see [Choosing a target](#choosing-a-target)).

## `remediate`: apply failing rules

```bash
kensa remediate -H rhel9-host.example.com -u admin --sudo -r ./rules
```

`remediate` runs each rule that is failing as a four-phase atomic
transaction: **Capture → Apply → Validate → Commit**. If validation
fails, the engine rolls the host back to the captured pre-state in the
same run, so a rule either lands cleanly or leaves no trace. A rule that
already passes is reported `PASS` and is not re-applied. Every committed
transaction is written to the store, which is what makes it reversible
later with [`kensa rollback`](05-rollback-and-history.md).

`remediate` is single-host: `--host` is required and there is no
`--inventory`.

---

## Choosing a target

Both commands take the same SSH connection flags.

| Flag | Meaning |
|---|---|
| `-H, --host` | Target hostname. Required (for `check`, required unless `--inventory`). |
| `-u, --user` | SSH user. Defaults to the current local user. |
| `-k, --key` | SSH private-key path. |
| `-p, --password` | SSH password. Omit the value (`-p`) for a TTY prompt. |
| `-P, --port` | SSH port (default 22). |
| `--strict-host-keys` | Verify SSH host keys; reject an unknown host. |
| `--no-strict-host-keys` | Trust on first use. This is today's default. |
| `-C, --capability KEY=VALUE` | Override a detected capability. Repeatable; on duplicate keys the last value wins (for example, `-C apparmor=true -C selinux=false`). |

Kensa drives the system `ssh` client (with ControlMaster), so your
`~/.ssh/config`, agent keys, and jump hosts all work as they normally
do for each master connection Kensa opens. A command can open several
masters. For example, `check` and `detect` open one; `remediate` and
`recover` open one, and in agent mode one more for the agent's session;
`remediate` in agent mode also opens one to read the target's identity;
`rollback` adds one to read the target's identity in either mode, and one
for the agent's session in agent mode; with a sudo password, `remediate`
and `recover` first open one to ask whether the host's sudo needs it. Every
remote command rides one of its command's own masters and never opens a
connection beside them, because a new connection could reach a different
machine. Each connection has its own
control socket, and the master sends a keepalive every minute, so a
connection a firewall drops silently fails within about three to four
minutes.

When a master is gone, refuses a new session (sshd's `MaxSessions` limit),
or has expired after four hours with no command, the command fails as a
lost connection: `check` reports the rule as ERROR, never PASS or FAIL.
In `remediate`, a rule whose pre-check fails this way is reported ERROR,
`errored` with the host unchanged, and nothing is applied for it. A
transaction step's completion is unknown. A post-apply re-check that fails
this way does not commit the change: the inline rollback runs. When the
transaction armed a deadman with a durable leg (`systemd-run` or `at`),
the deadman is kept, the transaction ends `rollback_failed`, and new work
on the host waits for the acknowledgment the outcome names. An inert arm,
which has no durable leg, is canceled, and the status follows the inline
rollback. A post-apply re-check that cannot read the host for any other
reason also does not commit the change: the inline rollback runs, and the
deadman stays armed until the restore reads back. A restored host ends
`rolled_back`; a restore that cannot be confirmed ends `rollback_failed`,
and `remediate` exits 1.

The same check and remediation rules apply if the local SSH client
cannot start or returns no status. A closed transport or a startup
failure means the command was never sent. After startup, a missing
status leaves the command's completion unknown.

A remote command that itself exits 255, or that a signal ends, is reported
the same way. Where `auditctl -l` lacks `CAP_AUDIT_CONTROL` (as in many
containers) it exits 255, so `audit_rule_exists` rules report ERROR there,
not SKIP.

### Inventory (`check` only)

```bash
kensa check --inventory hosts.ini --sudo -r ./rules
kensa check --inventory hosts.ini -w 10 --sudo -r ./rules
```

| Flag | Meaning |
|---|---|
| `-i, --inventory` | Ansible-style `inventory.ini` for a multi-host check. |
| `-l, --limit` | Limit inventory hosts to a glob/group pattern (ansible `--limit` semantics). |
| `-w, --workers` | Concurrent SSH connections, 1–50 (1 = sequential, the default). |

Each host scans independently; stdout carries the concatenated per-host
result documents. `remediate` and `rollback` are single-host and have no
inventory mode.

---

## Selecting rules

Rules come from three additive sources, combined into one set before any
filter is applied:

| Flag | Meaning |
|---|---|
| `-r, --rules-dir DIR` | Scan a directory for `*.yml` rule files. |
| `--rule FILE` | Load one rule YAML file, strictly: a parse error fails the command. Repeatable; additive with `--rules-dir` and positional args. |
| *positional* `rule.yml …` | Load named rule files directly. |

With the `kensa-rules` package installed, the corpus lives at
`/usr/share/kensa/rules` and is picked up automatically when you pass no
rule source at all. (Resolution order: explicit `--rules-dir` wins;
positional rule files alone skip the directory walk; otherwise the
default path is used; otherwise you get a usage error naming all three
fixes.)

### Filters

Filters narrow the loaded set. They combine with AND across *kinds*
(a rule must satisfy every filter you give) and OR *within* the
repeatable ones.

| Flag | Repeatable | Meaning |
|---|---|---|
| `-s, --severity` | yes (OR) | `critical` \| `high` \| `medium` \| `low`. |
| `-t, --tag` | yes (OR) | A rule matches if its `tags:` array contains any of these. |
| `-c, --category` | no | Single category (for example, `-c access-control`). A later `-c` overrides an earlier one. |
| `-f, --framework` | no | Keep rules mapping any control under FRAMEWORK (for example, `-f cis-rhel9`). Hyphen and underscore are interchangeable: `-f cis-rhel9` == `-f cis_rhel9`. |
| `--control` | yes (OR) | `FRAMEWORK:CONTROL` (for example, `--control cis-rhel9:5.1.12`). The framework portion accepts a hyphen or an underscore. |

```bash
# Critical + high only:
kensa check -H rhel9-host.example.com -s critical -s high -r ./rules

# One framework, one control:
kensa check -H rhel9-host.example.com -f cis-rhel9 --control cis_rhel9:5.1.12 -r ./rules
```

### When a framework selects conflicting rules

A framework can include controls for different host roles. Kensa reports
conflicts during a scan. By default, remediation refuses a conflicting
selection before connecting to the host, even if a later capability
check would skip one rule.

Select a reviewed subset with one `--rule FILE` per file. Use the paths
below relative to the installed rules directory or the repository's
`rules/` directory. Leave out `--rules-dir` and positional files to avoid
adding unrelated rules. A control filter can match several rules.

| Framework | Server where policy requires GDM removal | Desktop using GDM, example control |
|---|---|---|
| CIS RHEL 8, 9 and 10 | `services/gdm-removed.yml` | `services/gdm-disable-user-list.yml` |
| STIG RHEL 8 | `services/gdm-removed.yml` | `services/gdm-disable-user-list.yml` |
| STIG RHEL 10 | `services/gdm-removed.yml` | `services/gdm-smartcard-removal-lock.yml` |

For example, preview the desktop selection with a scan from the repository
root. This example checks one setting.

```bash
kensa check -H desktop.example.com --rule rules/services/gdm-disable-user-list.yml
```

For STIG RHEL 10, review which policy governs SSH cryptography separately.
Include `services/pkg-openssh-server-present.yml` as a prerequisite if
selecting a policy. The policy files are under `access-control/`.

- System policy uses `ssh-crypto-policy.yml`.
- Explicit directives use `ssh-ciphers-fips.yml` and `ssh-macs-fips.yml` together.

These choices cover distinct STIG controls. Passing one does not satisfy
the others. Confirm the applicable policy before remediation. Kensa cannot
roll back the `command_exec` step in `ssh-crypto-policy`. See
[nontransactional mechanisms](10-mechanisms.md).

Include prerequisites explicitly because
`depends_on` orders rules already selected. Check that any further
filters retain those prerequisites.

Record the selected IDs, omitted controls and their applicability decisions.
For example, the desktop check above leaves every other framework rule
unassessed.

Kensa checks `gdm-xwayland-disabled` automatically, but remediation is
manual. For `gdm-xdmcp-disabled`, verify the detected GDM capability.
With GDM, Kensa checks the setting automatically and remediation is manual.
Without GDM, the rule selects package removal instead.

### Rule variables

Some rules carry `{{ var }}` placeholders (for example a faillock
threshold). You supply values two ways:

| Flag | Meaning |
|---|---|
| `-x, --var KEY=VALUE` | Override one variable. Repeatable. Wins over `--config-dir`/`defaults.yml`. |
| `--config-dir DIR` | Directory holding `defaults.yml`, the variable-defaults source. |

> **Security note.** A `--var` value is spliced literally into the rule
> YAML and may flow into shell commands the handlers run on the target.
> Pass only trusted input. This is a known trust boundary: Kensa treats
> `--var` values as operator-supplied and does not sanitize them.

---

## Privilege: sudo

Most compliance checks read root-owned files, so you almost always
use `--sudo`. Kensa supports both passwordless and password sudo.

| Flag | Meaning |
|---|---|
| `--sudo` | Wrap remote commands in sudo. |
| `--sudo-password` | A sudo password for hosts where NOPASSWD is not configured. Omit the value (`--sudo-password`) for a TTY prompt, or set `KENSA_SUDO_PASSWORD`. Requires `--sudo`. |

- **Passwordless (default).** With `--sudo` alone, Kensa runs
  `sudo -n` and never prompts. If the host's sudoers policy requires a
  password, a connect-time probe fails fast: *configure NOPASSWD or
  supply a sudo password*.
- **With a password.** Supply it via `--sudo-password`, the prompt, or
  `KENSA_SUDO_PASSWORD`. The password is fed over the SSH session's
  **stdin**, never placed in argv and never recorded in evidence
  (`CheckEvidence` / Open Security Controls Assessment Language (OSCAL)).
  A wrong password is reported as *sudo password rejected*.

`SUDO_ASKPASS` / `sudo -A` is deliberately **not** supported: it needs an
askpass helper on the target, which the agentless model does not ship.

```bash
# Passwordless sudo:
kensa check -H rhel9-host.example.com -u admin --sudo -r ./rules

# Password sudo from the environment (CI-friendly, no value in argv):
KENSA_SUDO_PASSWORD=… kensa remediate -H rhel9-host.example.com -u admin --sudo -r ./rules

# Password sudo with an interactive prompt:
kensa check -H rhel9-host.example.com -u admin --sudo --sudo-password -r ./rules
```

---

## Live result rows (default text output)

In the default text output, `check` and `remediate` stream their results
**live**: one aligned row per rule, printed **as each rule completes**,
in scan order. You watch a long scan advance instead of waiting for a
buffered report. There is no `--progress` flag and no separate progress
channel; the rows *are* the text result, on stdout.

```
───────────────────── Host: rhel9-host.example.com ──────────────────────
  Platform: RHEL 9.6
  PASS   MED   cron-logging                 Ensure cron logging is enabled
  FAIL   LOW   journald-compress            Configure journald to compress logs  config_value: key "Compress" not found in /etc/systemd/journald.conf
  PASS   MED   rsyslog-installed            Ensure rsyslog is installed
  FAIL   MED   rsyslog-file-permissions     Ensure rsyslog log file creation mode is configured  config_value: key "$FileCreateMode" not found in /etc/rsyslog.conf

  6 passed, 8 failed  (of 14)
```

- A full-width `Host:` banner, then a `Platform:` line, then one indented row
  per rule. There is no column-header row.
- Columns are `STATUS  SEVERITY  RULE-ID  DESCRIPTION`, with a trailing detail
  appended on `FAIL` / `ERROR` / `SKIP` / `REFUSED` rows.
- `STATUS` is `PASS` / `FAIL` / `ERROR` / `SKIP`. `remediate` adds `FIXED`
  (remediated this run and verified by the rule's check), `STAGED` and
  `REFUSED` (the handler refused before changing anything; the host is
  unchanged, the rule still fails, and the row gives the reason; a refusal
  after a check that could not run is an `ERROR` row that gives the reason
  and says the verdict is not known);
  `PASS` there means already compliant. On `remediate` each row follows the
  rule's outcome (below). A rule whose pass no longer holds after the last
  rule gets a second row, and the tally counts the rule once, by its
  latest row.
- `SEVERITY` renders as `CRIT` / `HIGH` / `MED` / `LOW`.
- `STATUS` and `SEVERITY` are colored **only when stdout is a terminal**;
  redirected or piped output is plain text with no escape sequences.
- The tally lists only the non-zero outcomes and ends with `(of N)`; it adds a
  `skipped` (and `error`) count when any rule is skipped or errors. A
  refusal counts as failed or errored and is named there, as in
  `2 failed (2 refused, host unchanged)`.
- `-v, --verbose` (text only) expands the compacted PASSED list.
- `-q, --quiet` suppresses the default output entirely; errors still go
  to stderr.

The live rows apply to the **default human output only** (`--format
table`/`text`, or no format flag, with no `-o FILE`). Choosing a machine
format or an `-o FILE` destination turns the stream off; machine output
is always buffered and structured, never interleaved with rows.

The exit code and every `-o` output are produced from the canonical
`ScanResult` / `RemediationResult`, not reconstructed from the rendered
rows. Read the result document for the record of what happened; the rows
are the same data rendered for a human as it arrives.

---

## Outcomes: pass, fail, skipped, error

Each rule processed resolves to one of four outcomes, the canonical
compliance verdict carried on `ScanResult.Outcomes` and
`RemediationResult.Outcomes`. A remediation stopped early, while a recovery
holds the store, returns outcomes only for the rules it processed. On a
scan:

| Outcome | Meaning |
|---|---|
| `pass` | The host satisfies the rule. |
| `fail` | The host does not satisfy the rule. |
| `skipped` | The rule has no verdict on this host, and nothing went wrong. The skip reason says why (below). |
| `error` | The check could not be completed (a command failed, a read of the host failed or was denied, the host was unreachable mid-scan, a capability could not be probed). |

On `remediate` the same four outcomes have the meanings in
[Outcomes after `remediate`](#outcomes-after-remediate).

A skipped outcome can carry a skip reason (`RuleOutcome.SkipReason`;
`SkipReason` in `-o json`, and `skip_reason` in `-o jsonl` and native
evidence output). The key is left out when there is no reason:

| Skip reason | Meaning |
|---|---|
| `platform_not_applicable` | The rule's platforms do not include this host's OS (see [Platform gating](#platform-gating)). The rule is out of scope for this host. |
| `implementation_unavailable` | No implementation of the rule could be selected for this host. |
| `configuration_required` | The check needs a value only you can declare, such as the members of an authorized set. Declare it and the rule gets a verdict. |
| `evidence_unavailable` | The host cannot be read for the fact the check needs. No check gives this reason now: a read that failed or was denied is `error`. An `audit_rule_exists` check that cannot list the loaded audit ruleset reports `error` when `auditctl` is installed, and `fail` when it is not. |
| `ambiguous_evidence` | The host holds something that may already satisfy the rule, and the check cannot prove it either way. |

Only `platform_not_applicable` means the rule is out of scope. Every
other skip is a rule in scope that was not assessed. A skip with no
reason, or with a reason a consumer does not recognize, should be read
the same way. Some skips give no reason because the cause is not known
where the skip is decided: a command check that reports it cannot assess
the host (one exit code can mean a missing value or an unreadable host),
and a rule that could not be loaded because a variable it uses is not
declared. A rule built from several checks gives a reason only when every
one of its skipped checks gives the same reason.

These outcomes are what an embedder (OpenWatch) consumes; the legacy
`Transactions` surface, where `committed`/`rolled_back` double as
compliant/non-compliant, is kept only for backward compatibility.

### Outcomes after `remediate`

On `remediate`, each rule's outcome is `pass` or `fail` only where the
evidence proves it. Only a pass is checked again: when a later rule may
have changed the host, the check of each pass decided before that rule
runs again after the last rule, and a pass that no longer holds is
revised. A `fail`, `error` or `skipped` outcome reflects the host when its
own rule ran.

| Outcome | When |
|---|---|
| `pass` | The rule already passed, or the change committed and the rule's own check ran after the apply and passed (`TransactionResult.Verified`); and the check still passes after the last rule. |
| `fail` | The rule's check failed before any change, and the host was left unchanged (the transaction rolled back, was refused before any change, or stopped before any apply, including a rollback recorded as `errored` because its evidence could not be signed or stored) or the change is staged until a reboot; or a pass whose check, run again after the last rule, now fails. |
| `skipped` | The rule was not run: not this host's platform, no implementation of it could be selected, or ambiguous evidence. The skip reason says which when there is one reason. |
| `error` | Anything else. This includes a change that committed but that the check could not verify after the apply, a host left changed without that proof, any outcome other than a verified commit after a check that could not run before the change, and a pass whose check cannot run again. |

The signed evidence record is the authority for what the check found
after the apply, and `Verified` reports it. `-o oscal` marks a control
`satisfied` only when that record shows the check passed and the rule's
outcome is `pass`; a pass revised after a later rule is `not-satisfied`,
with a remark naming the revision. OSCAL exported later from stored
records reads only the signed record, which holds no revision, and does
not verify its signature.

The live rows, the buffered text report, `-o json` and `-o oscal` follow
the outcome. `FIXED` is shown only for a verified commit, and `ERROR` for
an outcome that is an error, such as a commit the check did not verify. A
revised pass is streamed as a second row for the rule, and the stream's
tally counts the rule once, by its latest outcome. Each row of the
buffered text report names the outcome it is counted under, then what
Kensa did, for example `error: applied (unverified)` or `fail: stopped
(host unchanged)`. A pass revised to `fail` is counted as `failed after a
later rule`, and its row gives the reason. `-o csv`, `-o pdf` and native
evidence output still report each transaction's status, not the outcome.

---

## Platform gating

A rule may declare a `platforms:` block (an OS family plus optional
`min_version`/`max_version`). Before evaluating, Kensa reads the host's
OS from `/etc/os-release` and compares:

- If the rule **does not apply**, it renders `SKIP` with a detail such as
  `not applicable: host RHEL 8.10, rule targets rhel >=9`, instead of a
  misleading pass or fail. On `remediate`, a skipped rule's remediation
  is **never applied** (the engine is provably not invoked for it).
- A rule with **no `platforms:` block** runs everywhere.
- A host whose `/etc/os-release` is **absent**, or has no `ID` line or an
  empty one, is never gated (every rule runs). Any other `ID` is the host's
  family: a rule for a different family is skipped, except that `rhel` and
  `redhat` count as one family and a rule with `derivatives: true` covers
  the other EL families.
- A read of `/etc/os-release` that **fails** is not an absent file: a
  transport error, a nonzero exit (for example `sudo` refusing) or no
  result at all. Then `check` reports every rule `error` and runs no
  check, and `remediate` refuses before it checks or changes any rule.
  A capability probe that fails at the transport does the same, instead
  of reading as the capability being absent. So a detection blip can
  neither skip rules nor turn the gate off.

Platform gating is the standalone-CLI safety net. In a fleet, OpenWatch
pre-filters by platform upstream; this in-engine gate exists for CLI
users running without it.

> The shipped corpus currently targets RHEL. Running it unmodified
> against Ubuntu skips the RHEL-only rules (they render `SKIP`), so a
> stock Ubuntu scan reports few or no in-platform rules today.

---

## Output formats

Two flag families control output. `--format` is the legacy single-format
selector; `-o`/`--output` is the current, repeatable, file-or-stdout
destination selector. Prefer `-o`.

| Flag | Meaning |
|---|---|
| `--format` | `check`: `table`, `json`, `jsonl`. `remediate`: `table`, `json`. **Deprecated**; use `--output`. |
| `-o, --output FORMAT[:PATH]` | Output destination. Repeatable. `PATH` omitted (or `-`) means stdout. |
| `-q, --quiet` | Suppress default output. |
| `--oscal FILE` | (`remediate` only) **Deprecated** alias for `-o oscal:FILE`. |

`FORMAT:PATH` lets you fan out to several artifacts in one run:

```bash
# JSON to a file:
kensa check -H rhel9-host.example.com --sudo -o json:result.json -r ./rules

# Two artifacts at once: JSONL on stdout + OSCAL to a file:
kensa check -H rhel9-host.example.com --sudo -o jsonl -o oscal:assessment.json -r ./rules

# Remediation, JSON on stdout + OSCAL to a file:
kensa remediate -H rhel9-host.example.com -u admin --sudo -o json -o oscal:/tmp/results.oscal.json -r ./rules
```

### Formats by command

| Format | `check` | `remediate` | Notes |
|---|---|---|---|
| `text`/`table` | yes | yes | Default; the live row stream. |
| `json` | yes | yes | The canonical result struct. |
| `jsonl` | yes | no | One JSON object per line (NDJSON); maps from `Outcomes`, with a first-class `skipped` count and a `skip_reason` on each skipped rule. |
| `csv` | yes | yes | Row-per-rule for spreadsheets. |
| `pdf` | yes | yes | Binary report (path required). |
| `evidence` | yes | yes | Kensa-native evidence document. |
| `oscal` | yes | yes | OSCAL 1.0.6 Assessment Results. |

### `-o evidence:` Kensa-native evidence

```bash
kensa check -H rhel9-host.example.com --sudo -o evidence:scan-evidence.json -r ./rules
```

Reproducible per-check proof behind each verdict: session and host
context plus, per rule, every command run with its stdout/stderr, exit
code, expected vs actual, and a `Truncated` flag (64 KiB per-field cap).
A command the transport returned no result for, or an error with one, is
recorded with exit code -1 and a stderr that begins
`kensa: the transport returned no result: ` followed by the error. That
prefix, not -1 alone, marks the case: a command killed by a signal can
also report -1.
On `check` this document is **unsigned**; the Ed25519 signature is
exclusive to the remediation evidence-envelope path.

### `-o oscal:` OSCAL 1.0.6

```bash
kensa check -H rhel9-host.example.com --sudo -o oscal:assessment.json -r ./rules
```

A NIST OSCAL 1.0.6 Assessment Results document: one finding and one
observation per rule, framework refs as token-valid control-ids, the
verbatim command in `remarks`, raw stdout as base64 back-matter. The
output is conformance-gated against the vendored OSCAL 1.0.6 schema. The
scan-path OSCAL is **unsigned by design**; the remediation path
(`remediate -o oscal:`) anchors it in the signed evidence envelope.

> The evidence and OSCAL **schema files** are dev/CI assets and are not
> shipped in the rpm/deb until v1.0.0 (founder decision, 2026-06-13). The
> evidence and OSCAL **output** ships normally; only the schema files are
> unshipped.

---

## Agent mode

On `remediate`, Kensa runs the apply path through an on-host **agent** by
default. The agent drives kernel primitives directly (`/proc/sys` writes,
atomic file replacement, `delete_module(2)`, the systemd D-Bus helper,
audit netlink), which is what gives the file mechanisms their byte-exact
atomicity.

- `--sudo` spawns the agent as **root** (`sudo kensa agent`). The agent
  must run as root, or its direct `/proc`+`/etc` writes hit `EACCES`.
- Set `KENSA_NO_AGENT=1` to disable the agent and fall back to
  shell-best-effort. The fallback writes byte-identical files and records
  an identical pre-state, so capture and rollback are path-agnostic, but
  you lose the kernel-primitive atomicity on the agent-only mechanisms.

Before the agent is copied, `remediate` reads the target's identity over a
separate connection and over the agent's own connection, and refuses unless
both reach one machine (see [11 · Transport modes](11-transport-modes.md)).
On a target without Kensa's instance marker, it first writes the marker,
creating `/var/lib/kensa` when it is missing; nothing outside
`/var/lib/kensa` may be written before the agent starts (a write that is
cut off can leave a temporary `.instance-id.*` file there). It refuses, before the
marker write, when new work is not admitted on the host, for example while
an earlier transaction there is unfinished. It also refuses when the
target cannot be identified: the read fails, the instance marker is
present but this account cannot read it, or the marker cannot be written
and read back (if the write was denied, run it again with `--sudo`), or the marker is present but
does not hold a valid instance id. Kensa never replaces a malformed marker:
check it, then remove it by hand, or, if it is the machine's own damaged
marker, write back the instance id its earlier transactions recorded, so
they can still be rolled back and recovered. A refusal after the marker
write says nothing outside `/var/lib/kensa` was changed. `KENSA_NO_AGENT=1` remediates the target without the agent. Any of these refusals stops the whole run, rules that already
pass included, because the agent is bound before any rule is checked;
`kensa check` runs the checks without the agent. In agent mode, a
remediation that arms a deadman also reads the target's boot id and
refuses, with nothing changed, when it cannot be read.

`check` is read-only and does not spawn the agent.

---

## Exit codes

`kensa` follows a small, stable convention (see `kensa --help`):

| Code | Meaning |
|---|---|
| `0` | Success (also `--help` / `--version`). |
| `1` | Runtime error (connect failure, host error). |
| `2` | Usage error (bad flag, unknown subcommand, missing required arg). |

A scan that completes but finds failing rules still exits `0`; the
failures are in the result, not the exit status. Read the result
document (or the rows) for the compliance verdict.

`remediate` exits `0` when every rule passed, was fixed, or failed with
the host left unchanged. It exits `1` in two cases. The first is a rule
whose rollback failed, or whose restore Kensa could not confirm; each
such rule is named on stderr, and the host may differ from its state
before the run. The second is a rule refused because the host still has
deadman work retained from an earlier transaction, or another
transaction there is unfinished: `remediate` prints each refused rule to
stderr, with the retained timers or the unfinished transaction and the
command that finishes it ("could not proceed"). When a result document
is printed, it is complete and valid in every output format. A host holds one unfinished transaction
at a time, apart from a gate clearance on a replacement machine: after an interruption, or a run or recovery whose own rollback
left a step to restore, run the command the refusal names, then
remediate again. See
[05 · Rollback and history](05-rollback-and-history.md#one-unfinished-transaction-per-host)
and [retained deadman work](05-rollback-and-history.md#retained-deadman-work).

## Next

[05 · Rollback and history](05-rollback-and-history.md) covers undoing a
remediation, recovering from a crash, and querying the transaction log.
