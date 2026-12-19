# 09 · Command reference

_Applies to: Kensa v0.14.0. Last updated 2026-12-17._

This chapter documents every `kensa` command and flag. It is the
exhaustive counterpart to the task-focused chapters: for *how* to scan
and remediate, see [04-scan-and-remediate](04-scan-and-remediate.md);
for rollback and the transaction log, see
[05-rollback-and-history](05-rollback-and-history.md); for the mechanism
catalog a rule's remediation can name, see
[10-mechanisms](10-mechanisms.md).

Every flag below is taken verbatim from `kensa <command> --help`. Run
that yourself any time for the authoritative form on your installed
version.

## Invocation

```
kensa [global flags] <command> [flags]
```

| Command | Purpose |
|---|---|
| `detect` | Probe a host and print its capability set |
| `check` | Run read-only compliance checks (no apply) |
| `remediate` | Apply failing rules to a host |
| `rollback` | Roll back a past session (or a single transaction) by ID |
| `recover` | Compensate transactions interrupted before a terminal status |
| `history` | Query the transaction log |
| `plan` | Preview a rule transaction without executing |
| `mechanisms` | List registered handler mechanisms |
| `coverage` | Report framework control coverage (requires `--framework`) |
| `list` | Introspection commands (`kensa list frameworks`, `kensa list sessions`, `kensa list variables`) |
| `info` | Rule/control lookup: multi-criteria search over the corpus |
| `diff` | Compare two stored sessions and emit per-rule drift |
| `verify` | Validate the Ed25519 signature on an evidence-envelope JSON file |
| `migrate` | Apply pending schema migrations and backfill legacy sessions |
| `version` | Print version and exit |
| `agent` | Run kensa as a stdio agent on the target host (internal; see below) |

### Global flags

These apply to `kensa` itself, before the subcommand.

| Short | Long | Argument | Default | Meaning |
|---|---|---|---|---|
| `-h` | `--help` | | | Show help and exit |
| `-V` | `--version` | | | Print version and exit |
| `-D` | `--db` | `PATH` | `.kensa/results.db` | SQLite transaction-log path |

Run `kensa <command> --help` for a subcommand's own flags.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success (also `--help` / `--version`) |
| `1` | Runtime error |
| `2` | Usage error (bad flag, unknown subcommand, missing required arg) |

`remediate` uses exit `1` when any rule's rollback failed or Kensa could
not confirm the host was restored: a `rollback_failed` or
`partially_applied` rule, or a rule that errored or rolled back with the
host left changed. Each such rule is printed to stderr with its status and
transaction id. This exit `1` holds even when the result could not be
written in the format asked for.

`remediate` also uses exit `1` when any rule is refused because the host
has retained deadman work from an earlier transaction, or another
unfinished transaction; each refused rule is printed to stderr with the
command that finishes it.

In every case the result on stdout is still complete. Rules that failed or
errored with the host left unchanged still exit `0`.

`rollback --txn` uses exit `1` when the rollback is incomplete or only
partly restored a step; the JSON result is still printed on stdout.

`verify` uses exit `1` for an invalid or unverified signature, or rejection
by CLI policy. See [verify](#verify) for the full table and the v0.13.0
breaking change.

### Environment variables

| Variable | Used by | Effect |
|---|---|---|
| `KENSA_SUDO_PASSWORD` | `detect`, `check`, `remediate`, `rollback`, `recover`, `plan` | Sudo password for non-NOPASSWD hosts, as an alternative to `--sudo-password`. Never placed in argv or recorded evidence. |
| `KENSA_NO_AGENT` | `remediate` | Set to `1` to disable agent mode and fall back to shell-best-effort for the kernel-atomic file handlers. |
| `KENSA_SIGNING_KEY` | `remediate` | Path to the Ed25519 `.priv` file for a stable signer identity; without it an ephemeral key is generated per process (see [01-install](01-install.md)). |
| `KENSA_CONFIG_DIR`, `XDG_CONFIG_HOME`, `HOME` | `verify` | Resolve the default trust directory for public keys (in that priority order). |

## Common option groups

Several commands share the same target, rule, and output option groups.
They are defined once here and referenced by each command.

### Target options

For commands that connect to a host over SSH.

| Short | Long | Argument | Default | Meaning |
|---|---|---|---|---|
| `-H` | `--host` | `string` | | Target hostname (required unless noted) |
| `-u` | `--user` | `string` | current user | SSH user |
| `-k` | `--key` | `string` | | SSH private key path |
| `-p` | `--password` | `string[="<prompt>"]` | | SSH password; omit the value for a TTY prompt. The literal `<prompt>` is reserved. |
| `-P` | `--port` | `int` | `22` | SSH port |
| | `--sudo` | | | Wrap commands in sudo |
| | `--sudo-password` | `string[="<prompt>"]` | | Sudo password for non-NOPASSWD hosts; omit the value for a TTY prompt, or set `KENSA_SUDO_PASSWORD`. Requires `--sudo`. |
| | `--strict-host-keys` | | | Verify SSH host keys; reject unknown (overrides `--no-strict-host-keys`) |
| | `--no-strict-host-keys` | | default today | Trust on first use (explicit form for a future config-file override) |
| `-C` | `--capability` | `stringArray` | | Override a detected capability `KEY=VALUE`; repeatable (for example `-C apparmor=true -C selinux=false`). On duplicate keys, last value wins. |

Sudo behavior (passwordless vs. password, the stdin mechanism, and the
fail-fast probe) is covered in [04-scan-and-remediate](04-scan-and-remediate.md).
Not every command exposes every row: `rollback` and `recover` omit
`-p/--password`, and `recover` omits `-C/--capability`. Each command's
section lists exactly what it carries.

### Rule options

For commands that load and filter the rule corpus (`check`, `remediate`).

| Short | Long | Argument | Meaning |
|---|---|---|---|
| `-r` | `--rules-dir` | `string` | Directory to scan for `*.yml` rule files |
| | `--rule` | `stringArray` | Load a single rule YAML file (strict: parse errors fail the command); long-only, repeatable, additive with `--rules-dir` and positional `*.yml` args |
| `-s` | `--severity` | `stringArray` | Filter by severity, repeatable (`-s critical -s high`); choices: `critical\|high\|medium\|low` |
| `-t` | `--tag` | `stringArray` | Filter by tag, repeatable; matches rules whose `tags:` array contains any value |
| `-c` | `--category` | `string` | Filter by category (`-c access-control`); single value, NOT repeatable (later `-c` overrides earlier) |
| `-f` | `--framework` | `cis-rhel9` | Filter to rules mapping a control under FRAMEWORK; single value. Hyphen and underscore interchangeable (`-f cis-rhel9 == -f cis_rhel9`). |
| | `--control` | `stringArray` | Filter by `FRAMEWORK:CONTROL` (`--control cis-rhel9:5.1.12`); repeatable, OR across values; framework portion accepts hyphen or underscore |
| `-x` | `--var` | `stringArray` | Override a rule variable, `KEY=VALUE`; repeatable. Wins over `--config-dir`/`defaults.yml`. **VALUE is spliced literally into rule YAML and may reach shell commands. Pass only trusted input.** |
| | `--config-dir` | `string` | Directory holding `defaults.yml` (variable defaults source). Only `defaults.yml` is read today. |

Positional `rule.yml ...` arguments are additive with `--rules-dir` and
`--rule`. Default-path resolution when no rules are specified is covered
in [06-rule-authoring](06-rule-authoring.md) and the chapter on install
(`/usr/share/kensa/rules`).

### Output options

Most commands take a subset of these.

| Short | Long | Argument | Default | Meaning |
|---|---|---|---|---|
| | `--format` | `string` | `table` / `text` | Output format; the exact choices vary per command (see each section). Deprecated on the host commands in favor of `--output`. |
| `-o` | `--output` | `strings` | | Output destination `FORMAT[:PATH]`, repeatable (for example `-o json -o csv:results.csv`) |
| `-q` | `--quiet` | | | Suppress default output (errors still go to stderr) |
| `-v` | `--verbose` | | | (`check` only) Expand the compacted PASSED list; text format only |

`FORMAT` for `-o/--output` is one of `json`, `jsonl`, `csv`, `pdf`,
`evidence`, or `oscal`. `pdf` requires a `:PATH` destination (binary
output has no stdout form). Which formats each of `check` and
`remediate` accepts, and what each document contains, is covered in
[04-scan-and-remediate](04-scan-and-remediate.md) § Formats by command.

### remediate-specific options

| Long | Meaning |
|---|---|
| `--allow-conflicts` | Apply even when the selected rules declare `conflicts_with` each other. The default is to refuse: a conflicting selection fails fast rather than applying contradictory changes. |

---

## detect

Probe a host and print its capability set. Read-only; no mutations.

```
kensa detect [flags]
```

Carries the full [target options](#target-options) group (`-H` required).

**Output options:**

| Long | Argument | Default | Meaning |
|---|---|---|---|
| `--format` | `string` | `table` | Output format: `table` or `json` (deprecated; use `--output`) |
| `-o, --output` | `strings` | | Output destination `FORMAT[:PATH]`, repeatable |
| `-q, --quiet` | | | Suppress default output |

```bash
kensa detect -H rhel9-host.example.com -u admin --sudo
kensa detect --host rhel9-host.example.com --user admin --format json
```

A probe that fails at the transport is not reported as the capability
being absent: `kensa detect` prints the error and exits `1`. A probe that
runs and exits nonzero reports the capability absent.

## check

Run read-only compliance checks against one host or an inventory. See
[04-scan-and-remediate](04-scan-and-remediate.md) for the workflow.

```
kensa check [flags] [rule.yml ...]
```

Carries the full [target options](#target-options) group (`-H` required
unless `--inventory` is given) plus the inventory flags below, the full
[rule options](#rule-options) group, and the output options.

**Inventory options (additional target options):**

| Short | Long | Argument | Default | Meaning |
|---|---|---|---|---|
| `-i` | `--inventory` | `string` | | Ansible-style `inventory.ini` for multi-host check |
| `-l` | `--limit` | `string` | | Limit inventory hosts to a glob/group pattern (ansible `--limit` semantics) |
| `-w` | `--workers` | `int` | `1` | Concurrent SSH connections in `--inventory` mode (1–50; 1 = sequential) |

**Output options:**

| Long | Argument | Default | Meaning |
|---|---|---|---|
| `--format` | `string` | `table` | `table`, `json`, or `jsonl` (deprecated; use `--output`) |
| `-o, --output` | `strings` | | Output destination `FORMAT[:PATH]`, repeatable |
| `-q, --quiet` | | | Suppress default output |
| `-v, --verbose` | | | Expand the compacted PASSED list (text format only) |

**Other options:**

| Long | Default | Meaning |
|---|---|---|
| `--store` | off | Persist the scan as a session + transactions record in the SQLite store (`check` is read-only by default) |

```bash
kensa check -H rhel9-host.example.com -u admin --sudo -r /path/to/rules
kensa check --inventory hosts.ini -w 10 --sudo -r /path/to/rules
kensa check -H rhel9-host.example.com -s critical -s high -r /path/to/rules
kensa check -H rhel9-host.example.com -f cis-rhel9 --control cis_rhel9:5.1.12 -r /path/to/rules
kensa check -H rhel9-host.example.com -u admin --sudo -o jsonl rule1.yml rule2.yml
```

## remediate

Apply failing rules to a host. Each rule runs as a four-phase atomic
transaction; on validation failure the engine rolls back to the captured
pre-state. See [04-scan-and-remediate](04-scan-and-remediate.md).

```
kensa remediate [flags] [rule.yml ...]
```

Carries the full [target options](#target-options) group (`-H`
required), the full [rule options](#rule-options) group, and the output
options below.

**Output options:**

| Long | Argument | Default | Meaning |
|---|---|---|---|
| `--format` | `string` | `table` | `table` or `json` (deprecated; use `--output`) |
| `-o, --output` | `strings` | | Output destination `FORMAT[:PATH]`, repeatable |
| `--oscal` | `string` | | Write Open Security Controls Assessment Language (OSCAL) Assessment Results to this file (deprecated; use `--output oscal:PATH`) |
| `-q, --quiet` | | | Suppress default output |

Set `KENSA_NO_AGENT=1` to disable agent mode and fall back to
shell-best-effort for the kernel-atomic file handlers. Set
`KENSA_SIGNING_KEY` for a stable evidence-signer identity.

```bash
kensa remediate -H rhel9-host.example.com -u admin --sudo -r /path/to/rules
kensa remediate -H rhel9-host.example.com -s critical -t pci -r /path/to/rules
kensa remediate -H rhel9-host.example.com -f cis-rhel9 --control cis_rhel9:5.1.12 -r /path/to/rules
kensa remediate -H rhel9-host.example.com -u admin --sudo -o json -o oscal:/tmp/results.oscal.json
```

## rollback

Roll back transactions using captured pre-state. Pick exactly one mode.
See [05-rollback-and-history](05-rollback-and-history.md).

```
kensa rollback [MODE] [flags]
```

**Mode (pick one):**

| Short | Long | Argument | Meaning |
|---|---|---|---|
| | `--list` | | List rollback-able sessions (read-only) |
| | `--info` | `SESSION_ID` | Show session detail (txns + statuses) |
| | `--start` | `SESSION_ID` | Execute rollback for every committed transaction in the session (needs `--host`) |
| `-T` | `--txn` | `TXN_UUID` | Legacy: single-transaction rollback (needs `--host`) |
| | `--accept-target` | `TOKEN` | With `--txn` only: accept one target-identity refusal, by the token it printed |
| | `--accept-unrestorable` | `ID[,ID]` | With `--start` or `--txn`: roll back past the newer transactions the refusal names, which hold changes no rollback restores; the rollback may write over them and is reported partial |
| | `--accept-kept-outputs` | `UUID` | With `--txn UUID` only, the same id, and `KENSA_NO_AGENT=1`: roll the transaction back again and, if that ends with only the audit outputs kept, record it as final; not with `--accept-unrestorable` |
| | `--detail` | | Modifier: per-step breakdown that composes with `--list` and `--info` (not `--start` or `--txn`) |

Find session UUIDs first with `kensa list sessions`.

`--start` and `--txn` check, before any inverse, that the host is the
machine each transaction changed. `--start` checks every transaction first
and refuses the whole session if one fails; it accepts no token. A refusal
that offers a token prints the `--txn` command that accepts it; in agent
mode on a machine without Kensa's instance marker, `--start` prints the
newest transaction's command only, then the `--start` command to run
after it. With `KENSA_NO_AGENT=1` set, these printed commands begin with
it. See
[05 · Target identity](05-rollback-and-history.md#target-identity).

**Target options** (required for `--start` and `--txn`): `-H, --host`
(required for those modes), `-u, --user`, `-k, --key`, `-P, --port`,
`--sudo`, `--sudo-password`, `--strict-host-keys`,
`--no-strict-host-keys`. This command does **not** carry `-p/--password`
or `-C/--capability`.

**Output options:**

| Long | Argument | Default | Meaning |
|---|---|---|---|
| `--format` | `string` | `text` | Output format: `text` or `json` |
| `-q, --quiet` | | | Suppress default output |

```bash
kensa rollback --list
kensa rollback --info 8c3a1e2b-... --detail
kensa rollback --start 8c3a1e2b-... -H rhel9-host.example.com -u admin --sudo
kensa rollback --txn 9d4b... -H rhel9-host.example.com -u admin --sudo   # legacy
```

## recover

Compensate only transactions interrupted before they reached a terminal
status, using the durable crash-recovery journal. Terminal outcomes are never
replayed, with one exception: a recovery that did not finish resumes,
restoring only its pending steps. Each eligible open transaction is
rolled back from captured pre-state and recorded with its actual recovery
result. Identity mismatch, unknown quiescence, missing state, an unregistered
mechanism, or a failed inverse is refused or reported as failed; nothing is
called recovered unless restoration succeeded.
Holds an exclusive recover lock, so it never races a live kensa on the
same store. Run it after a crash, when no live kensa is operating the
host. See [05-rollback-and-history](05-rollback-and-history.md) and the
crash-recovery note in [10-mechanisms](10-mechanisms.md).

A transaction whose deadman timers are still recorded gates new work on the
host. The gate is checked under the host the caller names or the record
stores and, on the bundled SSH transport, under the name that transport
dials; another name or address for the same machine is not matched, and an
empty host name is checked against every host's records. While recovery
restores a transaction, the host stays gated until an outcome with nothing
pending is recorded. When a transaction's own recorded timers are all that
keeps it from recovery, recovery cancels them on the host and restores only
when the host confirms every one gone; only a root session (`--sudo`) can
confirm one.

Before it restores a transaction, cancels its recorded timers or resumes its
restoration, recovery checks that the host is the machine the transaction
changed. A refused transaction is left as it was, the other transactions are
still recovered, and the command exits nonzero. A refusal that offers a token
prints the `--txn UUID --accept-target TOKEN` command that accepts it. On a
replacement machine told apart from the recorded one, `--txn UUID
--acknowledge-quiescence` records a gate clearance for that machine instead:
new work under the host name is then admitted there, and nothing is restored.
In agent mode the agent's own connection must reach the same machine. See
[05 · Target identity](05-rollback-and-history.md#target-identity).

`--host` is required for restoration. `--txn` needs
`--acknowledge-quiescence`, `--accept-target`, or both, and each of those
needs `--txn`. For one transaction with detected unknown quiescence, supply
`--txn UUID` and `--acknowledge-quiescence` after the operator confirms that remote work stopped and
every listed timer completed its rollback or is gone without running. That
form cancels recorded timers on the host first and is refused unless the host
confirms each one gone, so it needs the host reachable; timers held by the
kensa agent process are released only when the target reports a boot id
other than the one recorded at their arm, and otherwise refused. It then resumes a recovery that did not
finish. For any other terminal transaction it records metadata only and runs
no inverse; with no recorded timers it can omit `--host` and makes no host
connection. Manual rollback is a separate command and reports any pending
indices it cannot restore. See
[05-rollback-and-history](05-rollback-and-history.md#acknowledging-a-transaction).

```
kensa recover [flags]
```

| Short | Long | Argument | Default | Meaning |
|---|---|---|---|---|
| `-H` | `--host` | `string` | | Scope recovery to this host; required for restoration and for canceling recorded timers, optional for acknowledging a terminal transaction with neither |
| `-u` | `--user` | `string` | current user | SSH user |
| `-P` | `--port` | `int` | `22` | SSH port |
| | `--key` | `string` | | SSH private key path |
| | `--sudo` | | | Wrap commands in sudo |
| | `--sudo-password` | `string` | | Sudo password for non-NOPASSWD hosts |
| | `--strict-host-keys` | | | Verify SSH host keys; reject unknown |
| | `--txn` | `UUID` | | Act on one transaction; requires `--acknowledge-quiescence`, `--accept-target`, or both |
| | `--acknowledge-quiescence` | | | Assert remote work stopped and every listed timer completed its rollback or is gone without running; recorded timers are canceled on the host first, and timers held by the kensa agent process are released only when the target reports a boot id other than the one recorded at their arm; requires `--txn` |
| | `--accept-target` | `TOKEN` | | Accept one target-identity refusal, by the token it printed; requires `--txn` |
| `-q` | `--quiet` | | | Suppress default output |
| `-D` | `--db` | `string` | `.kensa/results.db` | SQLite transaction-log path |

## history

Query the transaction log. Without filters, lists recent transactions.
See [05-rollback-and-history](05-rollback-and-history.md).

```
kensa history [flags]
```

| Short | Long | Argument | Default | Meaning |
|---|---|---|---|---|
| `-h` | `--help` | | | Show help and exit |
| `-H` | `--host` | `string` | | Filter by host ID |
| `-R` | `--rule` | `string` | | Filter by rule ID |
| `-S` | `--since` | `string` | | Filter since a duration (for example `24h`) or RFC3339 time |
| `-n` | `--limit` | `int` | `50` | Maximum rows to return |
| | `--format` | `string` | `table` | `table`, `json`, or `jsonl` (jsonl is transaction-list only) |
| `-T` | `--txn` | `string` | | Get a single transaction by UUID |
| `-a` | `--aggregate` | `string` | | Aggregate key: `by_host`, `by_rule`, `by_framework_control` |
| | `--stats` | | | Print summary stats (sessions, transactions, by status / severity / host) and exit |
| | `--prune` | `int` | | Delete eligible history and its journal/resolution metadata older than N days (destructive; long-only) |
| | `--force` | | | Skip the confirmation prompt for `--prune` (required in non-interactive runs) |
| `-q` | `--quiet` | | | Suppress default output |

```bash
kensa history                                  # 50 most recent
kensa history -n 200 --format jsonl | jq -c .  # streamable JSON Lines
kensa history -H rhel9-host.example.com -S 24h          # one host, last 24h
kensa history -a by_host -S 168h               # 7-day posture per host (Go durations use hours)
kensa history --prune 30 --force               # non-interactive prune
```

## plan

Preview a rule transaction without executing it. Returns a structured
plan with captured pre-state, apply steps, validators, rollback plan,
and warnings.

```
kensa plan [flags] rule.yml
```

| Short | Long | Argument | Default | Meaning |
|---|---|---|---|---|
| `-h` | `--help` | | | Show help and exit |
| `-H` | `--host` | `string` | | Target hostname (required) |
| `-u` | `--user` | `string` | current user | SSH user |
| `-P` | `--port` | `int` | `22` | SSH port |
| `-k` | `--key` | `string` | | SSH private key path |
| `-p` | `--password` | `string[="<prompt>"]` | | SSH password; omit value for a TTY prompt |
| | `--strict-host-keys` | | | Verify SSH host keys; reject unknown |
| | `--no-strict-host-keys` | | default today | Trust on first use |
| | `--sudo` | | | Wrap commands in sudo |
| | `--sudo-password` | `string[="<prompt>"]` | | Sudo password for non-NOPASSWD hosts; requires `--sudo` |
| | `--format` | `string` | `text` | Output format: `text`, `markdown`, `json`, `plain` |
| `-q` | `--quiet` | | | Suppress default output |

```bash
kensa plan -H rhel9-host.example.com -u admin --sudo --format markdown rule.yml
```

## mechanisms

List every handler mechanism registered with the kensa engine, marked
capturable (participates in atomic transactions) or non-capturable
(`transactional: false` escape hatch). See [10-mechanisms](10-mechanisms.md)
for the catalog and reversal levels.

```
kensa mechanisms [flags]
```

| Short | Long | Meaning |
|---|---|---|
| `-h` | `--help` | Show help and exit |

## coverage

Reports which controls in a framework are covered by the rule corpus.

`--framework` is required. There is no default framework: the frameworks
measure different things, and aggregating them would produce a number that
means nothing.

`--rules-dir` is **conditional**, not optional:

| Framework kind | `--rules-dir` | Why |
|---|---|---|
| Controls read from the corpus (`cis_rhel9`, `stig_rhel8`, `nist_800_53`, …) | required | kensa learns the controls from your rules |
| Ships an embedded objective catalog (`nist_800_171` today) | not needed | kensa already knows the control set |

For a corpus-read framework the report is **numerator-only**: it lists controls
that have rules, not the framework's full control set, because kensa does not
bundle an external control catalog for those. A framework with an embedded
catalog does report a denominator.

```
kensa coverage --framework FRAMEWORK [flags]
```

| Short | Long | Argument | Default | Meaning |
|---|---|---|---|---|
| `-h` | `--help` | | | Show help and exit |
| `-f` | `--framework` | `string` | | Framework to report on (required); hyphen and underscore are interchangeable |
| `-r` | `--rules-dir` | `string` | | Directory of rule YAMLs to scan; required unless the framework ships an objective catalog |
| | `--format` | `string` | `text` | Output format: `text` or `json` |
| | `--full` | | | In text output, show every rule ID per control (default: truncate to first 3) |
| | `--from-scan` | `string` | | Read a scan report so the objective report can use that fleet's identity architecture instead of showing both ceilings |
| `-q` | `--quiet` | | | Suppress default output |

```bash
kensa coverage --framework cis_rhel9 --rules-dir /path/to/rules
kensa coverage --framework nist_800_171                  # embedded catalog
kensa coverage --framework nist_800_171 --from-scan scan.json
kensa coverage -f cis_rhel9 -r /path/to/rules --full
```

To list handler mechanisms, run [`kensa mechanisms`](#mechanisms). `coverage`
was an alias for that command while the two were being separated; it is not one
now, and running it without `--framework` is a usage error rather than a
mechanism listing.

## list

Introspection commands for the rule corpus and the transaction store.

```
kensa list <subject> [flags]
```

| Subject | Purpose |
|---|---|
| `frameworks` | Per-framework control + rule counts (requires `--rules-dir DIR`) |
| `sessions` | List recent sessions in the transaction store (with IDs for `kensa diff`) |
| `variables` | Rule variables the corpus references, with type, default, default state, and the rules using each (requires `--rules-dir DIR`) |

### list frameworks

Lists every `framework_id` in the loaded corpus with the count of
distinct controls referenced and distinct rules referencing each. Counts
are DISTINCT, not entry-counts.

```
kensa list frameworks --rules-dir DIR [flags]
```

| Short | Long | Argument | Default | Meaning |
|---|---|---|---|---|
| `-h` | `--help` | | | Show help and exit |
| `-r` | `--rules-dir` | `string` | | Directory of rule YAMLs to scan (required) |
| | `--format` | `string` | `text` | Output format: `text` or `json` |
| `-q` | `--quiet` | | | Suppress default output |

### list variables

Lists every rule variable the loaded corpus references, with the type and
default Kensa ships for it and the rules that use it. Use it to find what a
site has to configure before a scan can assess those rules.

```
kensa list variables --rules-dir DIR [flags]
```

| Short | Long | Argument | Default | Meaning |
|---|---|---|---|---|
| `-h` | `--help` | | | Show help and exit |
| `-r` | `--rules-dir` | `string` | | Directory of rule YAMLs to scan (required) |
| | `--format` | `string` | `text` | Output format: `text` or `json` |
| `-q` | `--quiet` | | | Suppress default output |

Only variables the corpus references are listed. A variable Kensa ships a
default for but no rule uses is omitted, and a variable your own rules
introduce is listed with no type and no default.

`default_state` says which of three situations a row is in:

| State | Meaning |
|---|---|
| `value` | Kensa ships a non-empty default |
| `empty` | Kensa ships an explicitly empty default. Several authorized-set variables are empty on purpose, because only your site can say what belongs in them, and the rules using them stay skipped until you declare one |
| `absent` | Kensa ships no default. Your own rules introduced this name |

In JSON the default keeps its declared shape: an integer is a number, a list
is an array, and a string stays a string even when its value contains commas.
The text form prints the same values as JSON literals, so the two cannot
disagree about which is which.

This command describes a corpus, not a host. It reads Kensa's built-in
defaults only, takes no `--config-dir`, `--var` or host, and never prints a
value resolved from your configuration, so the same corpus reports the same
values on any machine. To record the values that actually applied to a host,
write native evidence from a scan
([`-o evidence:`](04-scan-and-remediate.md#-o-evidence-kensa-native-evidence));
its `host.effective_variables` block carries them. No other output format
reports them.

### list sessions

Lists recent sessions in the transaction store. The `session_id` column
is the UUID needed by `kensa diff`.

```
kensa list sessions [flags]
```

| Short | Long | Argument | Default | Meaning |
|---|---|---|---|---|
| `-h` | `--help` | | | Show help and exit |
| `-H` | `--host` | `string` | | Filter by hostname |
| `-n` | `--limit` | `int` | `20` | Maximum sessions to show (0 = unlimited) |
| | `--format` | `string` | `text` | Output format: `text`, `json`, or `jsonl` |
| `-q` | `--quiet` | | | Suppress default output |

## info

Multi-criteria lookup over a loaded rule corpus. Pick one mode; filters
compose with a positional `QUERY` (case-insensitive substring search over
title + description). `--rules-dir` is required.

```
kensa info [MODE] --rules-dir DIR [filters] [QUERY]
```

**Mode (pick one):**

| Short | Long | Argument | Meaning |
|---|---|---|---|
| | `--rule` | `string` | Show details for a single rule by ID (long-only; `-r` is `--rules-dir`) |
| | `--control` | `string` | Show rules mapping `FRAMEWORK:ID` (for example `cis_rhel9:5.1.12`) |
| `-L` | `--list-controls` | `string` | List every control referenced under FRAMEWORK with rule counts |
| `-r` | `--rules-dir` | `string` | Directory of rule YAMLs to scan (required) |

**Filter options** (compose with QUERY; the framework shortcuts also
narrow within `--rule`/`--control`):

| Long | Argument | Meaning |
|---|---|---|
| `--cis` | | Filter to the Center for Internet Security (CIS) family (`cis_rhel8`, `cis_rhel9`, `cis_rhel10`) |
| `--stig` | | Filter to the Security Technical Implementation Guide (STIG) family (`stig_rhel8`, `stig_rhel9`, `stig_rhel10`) |
| `--nist` | | Filter to the NIST 800-53 family (`nist_800_53`; not RHEL-versioned, so does NOT compose with `--rhel`) |
| `--rhel` | `int` | Filter by RHEL version (8, 9, or 10); composes with `--cis`/`--stig` (not `--nist`) |

`--cis`, `--stig`, and `--nist` are mutually exclusive.

**Output options:**

| Long | Argument | Default | Meaning |
|---|---|---|---|
| `--format` | `string` | `text` | `text`, `json`, or `jsonl` (jsonl is QUERY mode only) |
| `--limit` | `int` | `100` | Cap text output rows (search + list-controls modes); 0 = unlimited |
| `-q, --quiet` | | | Suppress default output |

```bash
kensa info ssh --rules-dir /path/to/rules                # substring search
kensa info ssh --cis --rhel 9 --rules-dir /path/to/rules # SSH rules in CIS RHEL9
kensa info --rule sysctl-ip-forward-disabled --rules-dir /path/to/rules
kensa info --control cis_rhel9:5.1.12 --rules-dir /path/to/rules
kensa info --list-controls cis_rhel9 --rules-dir /path/to/rules
kensa info file --rules-dir /path/to/rules --limit 0     # no truncation
```

## diff

Compare two stored sessions and emit the per-rule drift report: status
changes, rules added (in `SESSION_ID_2` only), and rules removed (in
`SESSION_ID_1` only). The `from → to` direction follows git-diff
convention, so `SESSION_ID_1` is the earlier snapshot. Comparing across
hostnames is allowed (a stderr note discloses the cross-host scope). Find
session IDs with `kensa list sessions`.

```
kensa diff SESSION_ID_1 SESSION_ID_2 [flags]
```

| Short | Long | Argument | Default | Meaning |
|---|---|---|---|---|
| `-h` | `--help` | | | Show help and exit |
| | `--format` | `string` | `text` | Output format: `text` or `json` |
| | `--show-unchanged` | | | Include rules whose status is identical between the two sessions |
| `-q` | `--quiet` | | | Suppress default output |

```bash
kensa list sessions                       # find session IDs first
kensa diff <id1> <id2>                     # compact drift report
kensa diff <id1> <id2> --show-unchanged    # include unchanged rules
kensa diff <id1> <id2> --format json       # programmatic output
```

## verify

The policy below applies since **v0.13.0, a breaking pre-1.0 release**.
Released v0.12.0 accepts valid v1 signatures; it cannot verify v2.

Verify the Ed25519 signature on a kensa evidence-envelope JSON file. The
public key is looked up by the envelope's `signing_key_id` in a trust
directory (a directory of `.pub` files produced by `kensa-keygen`).

Kensa signs committed remediation records. Scans saved by `check --store`
are unsigned, even when the stored status is `committed`. An early failure
before apply or a signing failure can leave an unsigned error record.
Recovery records can carry a signature. Check the signature and acceptance
policy for error records too. The decision alone cannot tell you whether
a signature exists. An unsigned
record exits `1` even with `--accept-legacy-v1`.

```
kensa verify <evidence-file> [flags]
```

Default trust directory, in priority order:
`$KENSA_CONFIG_DIR/keys/`, then `$XDG_CONFIG_HOME/kensa/keys/`, then
`$HOME/.config/kensa/keys/`. Override with `--trust-dir`.

| Short | Long | Argument | Default | Meaning |
|---|---|---|---|---|
| `-h` | `--help` | | | Show help and exit |
| | `--trust-dir` | `string` | matches `kensa-keygen` output dir | Directory of `.pub` files to look up `signing_key_id` |
| | `--format` | `string` | `text` | Output format: `text` or `json` |
| `-q` | `--quiet` | | | Suppress the body; mandatory v1 warnings still go to stderr |
| | `--accept-legacy-v1` | | `false` | Accept a valid v1 signature with the rollback-result limitation warning |

**Exit codes (verify-specific):**

| Code | Meaning |
|---|---|
| `0` | Signature is valid and accepted by CLI policy |
| `1` | Invalid/unverified signature or policy rejection, including valid v1 by default |
| `2` | Usage error: missing file, bad flag, wrong argument count or malformed JSON |

v2 authenticates every declared envelope field except `Signature` and
`SigningKeyID`, including all rollback results. Historical v1 excludes those
two fields and `RollbackResults`. Editing v1 rollback results is not detected
by its signature. The CLI rejects valid v1 by default. Explicit legacy
acceptance exits `0` with `--accept-legacy-v1`. Both v1 paths always warn on
stderr, even under quiet mode:

> Legacy v1 signature is valid; rollback results are not authenticated.

JSON `valid` retains its cryptographic meaning. `accepted` reports CLI policy.
`rollback_results_authenticated` is true only after a valid v2 signature:

| Record | valid | accepted | rollback_results_authenticated | Exit |
|---|---|---|---|---|
| Valid v2 | true | true | true | 0 |
| Valid v1, default | true | false | false | 1 |
| Valid v1, explicit legacy flag | true | true | false | 0 |

When a JSON body is emitted, its warnings include the mandatory v1 limitation.
Quiet mode may suppress that body but never the warning on stderr. Existing
key-rotation and key-ID warnings remain. The flag cannot bypass a bad
signature, missing trusted key, malformed key ID, unsigned record, or empty
or unknown version. Those exit `1`. Invalid or unverified records never report
authenticated rollback results. Some failures happen before a JSON body can
be produced; check the process exit status too.

```bash
kensa verify evidence.json
kensa verify evidence.json --trust-dir /etc/kensa/keys
set -o pipefail
kensa verify evidence.json --format json | jq -e .accepted
kensa verify historical-v1.json --accept-legacy-v1
```

For automation, use the command's exit status and `accepted` when a JSON body
is present. Do not use `.valid` alone as an acceptance decision. These extra
fields belong to the CLI; the Go API's `VerifyResult.Valid` remains a
cryptographic result for both known schema versions.

**Upgrade order:** test and upgrade affected verifiers before enabling their
v2 producers. Old verifiers reject v2 as an unknown version. Upgraded producers
label new envelopes v2, including paths that stay unsigned. Preserve old
records, signatures and public keys; do not rewrite or re-sign historical
evidence. If a producer upgrade is rolled back, retain a v2-capable verifier
for records already written as v2. Meet notice, migration, consumer and release
conditions before publishing or rolling out the breaking release. See
[evidence migration](07-integration.md#evidence-migration-for-v0130) for
consumer checks, numeric handling and deferred integrations. Unknown
consumers remain unassessed until explicitly dispositioned. A signature
authenticates canonical content; it
does not prove that a host was restored or that every raw JSON byte is intact.

## migrate

Apply pending schema migrations to the SQLite store and backfill
synthetic sessions for pre-Phase-4 transactions. Idempotent: a second
run finds no work and exits `0`. Pre-Phase-4 transactions (rows whose
`session_id` is NULL) are grouped one synthetic session per `host_id`,
with subcommand `legacy-backfill` so they're distinguishable from real
sessions in later `kensa history` / `kensa diff` runs.

```
kensa migrate [flags]
```

| Short | Long | Argument | Meaning |
|---|---|---|---|
| `-h` | `--help` | | Show help and exit |
| | `--db` | `string` | Override the default store path |
| `-q` | `--quiet` | | Suppress the migration summary (errors still go to stderr) |

```bash
kensa migrate
kensa migrate --db /var/lib/kensa/results.db
kensa migrate --quiet
```

## version

Print the kensa binary version. The top-level `--version` flag is the
canonical GNU/POSIX form; this subcommand is preserved for backward
compatibility and is planned for removal in v0.2.0.

```
kensa version
```

| Short | Long | Meaning |
|---|---|---|
| `-h` | `--help` | Show help and exit |

## agent

`kensa agent` runs kensa as a stdio agent on the *target* host. It is an
internal command; `remediate` spawns it on the target over SSH (as root
via `--sudo`) to drive the kernel-IO primitives directly; you do not
invoke it by hand. Run `kensa agent --help` on the target for its
protocol flags. See [10-mechanisms](10-mechanisms.md) for which handlers
use the agent path and `KENSA_NO_AGENT=1` to opt out.

## Companion binaries

The packages install three companion binaries alongside `kensa`. They
are documented where they are used; this table is the index.

| Binary | Purpose | Documented in |
|---|---|---|
| `kensa-validate` | Validate rule YAML files against the canonical schema (`kensa-validate --rules-dir DIR`); exit codes 0 (clean), 1 (errors), 2 (usage) | [06-rule-authoring](06-rule-authoring.md) |
| `kensa-keygen` | Generate the Ed25519 keypair (`.priv`/`.pub`) used for evidence signing and `kensa verify` | [01-install](01-install.md) |
| `kensa-systemd-helper` | Privileged D-Bus subprocess for the service handlers; installed to `/usr/libexec/`, invoked by kensa, never run by hand | [01-install](01-install.md) |

## Next

That completes the operator guide. For the rule-authoring schema and
mechanism details referenced throughout, return to
[06-rule-authoring](06-rule-authoring.md) and
[10-mechanisms](10-mechanisms.md).
