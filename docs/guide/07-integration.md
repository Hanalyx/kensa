# Integration

_Applies to: Kensa v0.13.0. Last updated 2026-11-12._

This chapter is for programs that **embed** Kensa (notably OpenWatch) rather
than run the CLI, consuming its `api`/`pkg/kensa` Go surfaces. The division of
labor: Kensa is to a single host what `git` is to a repository; OpenWatch (or
your own control plane) presents, schedules, and aggregates across a fleet, and
never re-implements what Kensa does for one host. Embedders import the **frozen**
`api/` contract (semver-stable; additive-only) plus the assembly layer
`pkg/kensa` (public, not frozen).

Programs importing the `api` Go package
(`github.com/Hanalyx/kensa/api`) should read a scan's compliance verdicts
from `ScanResult.Outcomes` (since v0.3.0): one `RuleOutcome` per rule
with a `ComplianceStatus` of `pass` / `fail` / `skipped` / `error`, the
rule's severity, a human-readable detail, and the rule's normalized
compliance-framework references (`FrameworkRefs`). Since v0.4.0 each
`RuleOutcome` also carries `Evidence []CheckEvidence`, one entry per
command the check ran, with the exact `Command`, captured
`Stdout`/`Stderr`, `ExitCode`, and `Expected` value: the reproducible
proof behind a verdict, so a consumer can show or re-verify the finding
without re-running the scan. `ScanResult` additionally exposes the
`Capabilities` and `Platform` the scan evaluated against, so the host
context a verdict was computed under is self-describing. A skipped
`RuleOutcome` can carry a `SkipReason` (`platform_not_applicable`,
`implementation_unavailable`, `configuration_required`,
`evidence_unavailable` or `ambiguous_evidence`); it is empty on every
other outcome, and on a skip whose cause is not known. Only `platform_not_applicable` takes a rule out of scope; treat
an empty or unrecognized reason as in scope and not assessed. The check-only
`ScanResult.Transactions` entries remain for backward compatibility, but
their `committed`/`rolled_back` statuses are a legacy encoding of
compliant/non-compliant; prefer `Outcomes` for an unambiguous verdict.
The doc comments in `api/scan.go` are the authoritative reference.

A remediation has the same verdict surface: `RemediationResult.Outcomes`
holds one `RuleOutcome` per rule, index-aligned with `Transactions`. Each
`TransactionResult` also carries `Verified`, true only when the change
committed and the rule's own check passed after the apply; the signed
post-apply re-check result in the evidence envelope is the authority for
it. A committed change that is not `Verified` has the outcome `error`.
Only a pass is checked again: when a later rule may have changed the host,
the runner re-runs the check of each pass decided before that rule after
the last rule, and revises one that no longer holds. A `fail`, `error` or
`skipped` outcome reflects the host when its own rule ran.

Loading the rule corpus from a consuming program is public surface too
(package `github.com/Hanalyx/kensa/pkg/kensa`, since v0.3.1):

- `kensa.LoadRules(dir, paths, vars)`: corpus → `[]*api.Rule` ready for
  `Scan`/`Remediate`. Uses the CLI's path-resolution policy (explicit
  dir → explicit files → the `kensa-rules` package's installed corpus at
  `/usr/share/kensa/rules`), and substitutes `{{ name }}` rule templates
  against kensa's embedded defaults merged with the caller's `vars`
  (caller wins). That `vars` map is where an orchestrator injects
  operator-configured values. In the next release, each value is type
  checked first (unreleased; v0.13.0 does not check it), by the same rules
  as `--var`, and a value that does not fit fails the load with
  the variable named. Strict: a bad file or undefined variable fails the
  load with the file named; nothing is skipped silently.
- `kensa.CheckVarValue(name, raw)` (unreleased; not in v0.13.0): the
  same type check for one value, so an operator form can refuse `three`
  where a whole number belongs before anything is saved. An empty value,
  and a variable Kensa ships no default for, are accepted.
- `kensa.BuiltInVars()`: the embedded variable defaults (name → value),
  for rendering an operator configuration UI. Review
  `rsyslog_remote_server`, `chrony_ntp_pool`, and `banner_text`: their
  defaults are organization-specific placeholders.
- `kensa.RuleVariables(dir)`: template variable → rule IDs using it,
  for showing operators what an override affects.

`kensa.LoadRuleSummaries(dir, paths, vars)` loads the same corpus as
`LoadRules` and returns one `RuleSummary` per rule instead of the full
rule: the catalog view, with the rule's title, severity, framework
references, platforms and a summary of its remediation.

A program that links the Kensa module can also load the corpus of that
exact module version from inside its own binary (since v0.12.0).
Package
`github.com/Hanalyx/kensa/rules` embeds the corpus, and `rules.FS()`
returns it as a file tree. Load it with the file-tree forms of the
loaders:

- `kensa.LoadRulesFS(fsys, vars)`, `kensa.RuleVariablesFS(fsys)` and
  `kensa.LoadRuleSummariesFS(fsys, vars)` behave as `LoadRules`,
  `RuleVariables` and `LoadRuleSummaries` do for a directory. The
  differences are that there is no path resolution and no list of
  explicit files, and paths in errors are relative to the tree.
  `LoadRulesFS` is strict in the same way as `LoadRules`.
  `RuleVariablesFS` is lenient in the same way as `RuleVariables`: an
  undefined variable is reported, not an error.

With the embedded corpus, the engine and the corpus always come from the
same module version. A newer corpus beside an older engine can fail to
load, because newer rules can use variables whose defaults only newer
engines carry. The standalone `kensa` binaries do not embed the corpus.
They read it at run time, so the `kensa-rules` package can update it
without a binary release.

To record which corpus produced a verdict, store its identity beside the
scan result. These two functions are unreleased. They are not in v0.13.0
and ship in the next release.

- `kensa.DescribeCorpus(dir, paths)` resolves `dir` and `paths` the same
  way `LoadRules` does and returns a `Corpus` with three fields.
  - `Version` is the declared release, read from `rules/.corpus-version`.
    The `kensa-rules` package, the with-rules tarball and the embedded
    corpus all carry the marker, and it equals the release version.
  - `Digest` is a `sha256:` digest over each rule file's relative path
    and content. It moves when a rule changes, is renamed or moves to
    another category. It does not move for the marker or for any other
    file.
  - `Source` says which of the two identifies the corpus: `declared`
    (marker present), `computed` (no marker, as in a source checkout;
    `Version` is empty) or `none` (rule paths and no directory, so there
    is no corpus to describe).
- `kensa.DescribeCorpusFS(fsys)` does the same for a file tree such as
  `rules.FS()`. The same corpus gives the same result through either
  form.
- A directory or tree with no rule files is an error, even when it holds
  the marker. `LoadRules` refuses it too, unless you pass rule paths. Then
  `LoadRules` loads the paths, and `DescribeCorpus` still refuses, since it
  identifies the directory only. A symlinked directory given without
  a trailing slash is not walked, by `LoadRules` or by `DescribeCorpus`, so
  both return that error; pass the path with a trailing slash. The tree form
  follows the link, since `os.DirFS` does.

`DescribeCorpus` identifies the directory corpus only. When you pass rule
paths together with a directory, `LoadRules` loads the directory and then
each path, but the identity covers none of those paths. The result is the
same with or without them. If you load extra paths beside a directory,
record which paths you passed yourself.

Do not copy the rule files into a consuming repo and do not re-implement
the loader. The corpus ships as the signed `kensa-rules` package and as
the embedded `rules` package. Rules that use `{{ var }}` templates only
parse through the substitution chain above.

Constructing a scanner with your own transport is public surface as well
(since v0.3.2): embedders whose credential model the bundled on-disk-key
ssh factory cannot serve (for example, credentials decrypted in memory only)
supply their own `api.TransportFactory`:

- Scan-only (no engine, store, or signer constructed):
  `api.New(api.Config{Scanner: kensa.NewScanner(), TransportFactory: yours})`.
  The backend is stateless: one shared instance is safe for concurrent
  `Scan` calls. `Remediate` on this construction errors by design.
- Full service (remediate, history, transaction log, where a transaction is
  Kensa's four-phase change operation: capture, apply, validate, then commit
  or roll back):
  `kensa.DefaultWithTransportFactory(ctx, storePath, yours, engineOpts...)`.

Exporting a scan as a standards artifact is public surface too (package
`github.com/Hanalyx/kensa/pkg/kensa`, since v0.4.1). A scan's verdicts
and their embedded check evidence convert to an Open Security Controls
Assessment Language (OSCAL) 1.0.6 Assessment Results document with no
shelling out to the CLI:

- `kensa.ExportOSCALScan(result, hostname)` → `[]byte` of OSCAL 1.0.6 AR
  JSON (`kensa.WriteOSCALScan(w, result, hostname)` streams to an
  `io.Writer`). One finding + observation per rule, the `CheckEvidence`
  embedded as relevant-evidence, framework refs as control-ids. The scan
  document is **unsigned** by design; it is derived from the read-only
  `ScanResult`.
- `kensa.ExportOSCAL(envelope)` / `kensa.WriteOSCAL(w, envelope)`: the
  remediation counterpart, rendering a signed `api.EvidenceEnvelope`
  (the audit-truth-of-record a transaction produces) as OSCAL from the
  envelope's fields alone. It does not verify the signature; verify the
  envelope first when integrity matters.
- `kensa.ExportOSCALForOutcome(envelope, outcome)`: for a live
  remediation result, pass each transaction's envelope with the rule's
  outcome from the same result (`RemediationResult.Outcomes`). A pass
  the run revised after a later rule then exports `not-satisfied`, as
  `kensa remediate -o oscal` does; `ExportOSCAL` on the envelope alone
  would report it `satisfied`.

### Evidence migration for v0.13.0

For planned breaking pre-1.0 v0.13.0, `api.VerifyResult.Valid` still reports
cryptographic validity for both v1 and v2. Integrations must apply their own
acceptance policy. Historical v1 does not authenticate rollback results;
v2 does. CLI-only `accepted` and `rollback_results_authenticated` fields do
not add fields to the Go API. Storage, rendering and OSCAL export do not by
themselves prove that a signature was checked. Test and upgrade affected
verifiers before enabling v2 producers; old verifiers reject v2. Preserve
historical records and see [verify](09-reference.md#verify) for migration.

CLI and SQLite audit-envelope reads select decoding by schema version. v1
retains the released float64 normalization of generic `Data` numbers, including
its rounding and large-integer limitations. v2 preserves exact numeric tokens
with `json.Number`; consumers that inspect concrete Go number types must
account for that when upgrading. There is no signature-based fallback to
another numeric form. The signer and API verifier retain historical v1 bytes
for caller-supplied values; API validity does not promise that the legacy CLI
can represent every such value. The separate restoration-state decoder and
stored historical rows are unchanged.

Before upgrading a producer:

1. Inventory every reader, verifier and export path that receives its evidence.
   Test storage and export separately from signature verification. Include
   historical v1, new v2, fractional/exponent numbers and large integers.
2. Make a v2-capable verifier and the required public keys available first.
   Update CLI automation to check process status and `accepted`, rather than
   `.valid` alone. Intentional v1 acceptance needs `--accept-legacy-v1` and
   retains the limitation warning.
3. Preserve original records and keys. Keep the v2-capable verification path
   available if the producer is reverted. Reverting only the producer does
   not make its existing v2 records readable by an older verifier.
4. Complete the applicable notice and migration steps before enabling the
   producer. If a downstream path is unassessed, exclude it from that rollout
   or complete its assessment first. Record the actual path and owner.

OpenWatch's Kensa dependency remains at v0.10.0. Its v0.13.0 compatibility
assessment and dependency upgrade are deferred. That disposition is not a
compatibility certification and does not block independent Kensa preparation.
Assess compatibility before any later OpenWatch upgrade. An unchanged
module pin does not isolate OpenWatch from evidence sent by other Kensa
installations. Such an exchange path must be assessed or excluded before
those producers are enabled; deferral alone does not satisfy this condition.


The OSCAL byte production is conformance-gated against the vendored NIST
OSCAL 1.0.6 schema; these `pkg/kensa` functions are the importable entry
points to it.

Showing an operator what a transaction found on the host before it changed
anything is public surface as well:

- `kensa.DescribePreState(pre)` → one operator-readable line for an
  `api.PreState`, such as `PASS_MAX_DAYS 99999 in /etc/login.defs` or
  `auditd, enabled, active`. It accepts a pre-state from a
  `TransactionResult`, from a `TransactionRecord` read back out of the
  transaction log, or from a `Plan` in a preview flow.

The line comes from the handler that captured the state, because
`PreState.Data` is mechanism-specific: each capturable mechanism records its
own keys, and only the handler knows what they mean. Handlers register by
importing `pkg/kensa`, so nothing further is wired up. A mechanism that is
not capturable renders a fixed marker rather than an empty string, so a
consumer can tell "this mechanism cannot capture" apart from "no summary
available".

Two properties to build on:

- **The summary is a projection, not evidence.** `PreState.Data` stays the
  authoritative capture and the thing an auditor reads. The rendered text is
  not semver-frozen, not parseable, and may change in any release including
  a patch. Deriving it on read costs nothing and always matches the
  installed version; a consumer that persists it instead should record the
  Kensa version alongside, so a corrected description can be re-run over the
  rows it affects.
- **A summary never contains a captured file body.** Captured state is kept
  verbatim so rollback can restore it, and is not scrubbed, but a summary
  is shown inline where the raw capture usually is not. Multi-line or long
  values are replaced by a size marker (`/etc/pam.d/sshd, 1.4 KiB`). Values
  under field names denoting credentials are redacted, and configuration
  lines are additionally scanned for a credential-bearing key inside the
  line. This is elision by construction, not a secret scanner: a credential
  in an unexpected shape can still reach a summary, so treat the output as
  operator-visible text. Render
  `PreState.Data` itself only where you would show the full capture.

### Held hosts

Kensa refuses new work on a host while an earlier transaction there is
unfinished or keeps retained deadman work. It also refuses when the host a
deadman was armed on is not known, or when the store cannot be read to
check. Each of these refusals matches `api.ErrHostHeld`, on
`TransactionResult.Error` and on a rollback's error:

```go
var held *api.HostHeldError
if errors.As(res.Error, &held) {
    // held.Kind: unfinished, retained_deadman, missing_arm_host or check_failed
    // held.Holders: the holding transactions and their recorded hosts
    // held.Detail: the refusal text, with the command that clears the hold
}
```

The result's status stays `errored`, and the text is the same as before.
A `check_failed` hold still unwraps to the store's error, and so does the
`*api.HostHeldError` itself, so `errors.Is` tells a held host apart from a
store you could not read. A rollback of a transaction whose remote
quiescence is unknown is refused as an `unfinished` hold that names that
transaction, until `kensa recover` acknowledges it. A rollback refused
because a newer transaction on the host must be undone first is about
order, not a hold, and does not match `api.ErrHostHeld`.

A command in a refusal names the service's store by its absolute path, as
`kensa --db '/path/to/store.db' recover ...`, quoted for a POSIX shell. A
relative store path, the default `.kensa/results.db` included, is resolved
against the service's working directory, so an operator can run the
command as printed from any directory.

A run can commit and still fail its cleanup. If it cannot clear its
retained deadman record, the host stays held as `retained_deadman` until
`kensa recover` confirms the deadman legs are gone. If it cannot delete its
journal row, nothing is held: the row is not listed or restored by
recovery, and recovery does not order other entries behind it.

A hold on new work matches the host by the name the transaction recorded
and, when you set `HostConfig.HostUUID`, by that host id too. A transaction
that reaches PREPARE records the HostUUID on its recovery journal entry and
its transaction record, so an interrupted transaction recorded with the same
HostUUID refuses new work on the host whatever name it recorded: a host
whose address changed stays held by work recorded under its old address. A
run refused or failed before PREPARE is recorded without the HostUUID. A
custom `Scanner` that does not implement `ScannerWithTarget` cannot receive
it, so `Remediate` refuses before connecting when the HostUUID is set and
the `Scanner` lacks that surface. Give each host its own HostUUID, such as the id your inventory
gives it, or leave it empty to match by name alone. `FleetID` stays fleet
membership and never holds a host.

A holder matched by its HostUUID alone is named in `held.Holders` with its
recorded host and `HostUUID`, and the refusal says it is held by host id.
The recover command it prints names the recorded host, because recovery
finds the holder only under that name. With Kensa's own engine, the one
`pkg/kensa` wires, `Rollback` and `RollbackCheckedTarget` match on the host
name and HostUUID recorded on the transaction they roll back and also on the
`Hostname` and `HostUUID` in your `HostConfig`; a custom `Config.Engine`
receives only the record. Recovery matches on the HostUUID recorded on the
entry it acts on. Work
recorded before an upgrade to a store that records the HostUUID has none,
and matches by name alone.

### Checking a store before opening it

A store in an older format that still holds a transaction an earlier
release left interrupted refuses to open, and the store is left unchanged.
That release's `kensa recover` finishes the transaction. Match that refusal with
`errors.Is(err, kensa.ErrInterruptedLegacy)`. To find it before opening the
store, call `kensa.CheckStore(ctx, path)`. It returns the store's
version, whether opening it would migrate, and the interrupted
transactions the migration would refuse, each with its recorded host.

`CheckStore` does not migrate the store. It reports a missing store as
absent and creates nothing for it. A store closed cleanly keeps every file
byte for byte, including when the store's directory is not writable. Beside
its write-ahead log and shared-memory file, with another process writing
the store or not, it opens both read-only. It reads the committed state,
the log included, and the store, the log and the shared-memory file keep
their bytes.

It returns an error rather than an answer in two cases:

- Another process opens, writes or closes the store during its read
  (`kensa.ErrStoreChangedDuringCheck`). A writer that closes the store
  removes the log. The check's read-only open may then create an empty log
  in its place, owned by the caller. The error names that file, and the
  check leaves it in place.
- It finds a write-ahead log with no shared-memory file
  (`kensa.ErrStoreNotClosedCleanly`).

End-to-end, the whole consumer chain is public:
`kensa.LoadRules(…, operatorVars)` → construct (either form above) →
`Scan` → `ScanResult.Outcomes` → `kensa.ExportOSCALScan(…)`.
