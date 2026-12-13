# Kensa Versioning Plan

**Document Version**: v0.0.1
**Created**: 2026-05-13
**Status**: Active

---

## Overview

Kensa uses **Semantic Versioning 2.0.0** (SemVer) with a single source of
truth (`VERSION` file) and codenames for major releases. The `api/` package
is held to a stricter contract: it is the public Go API consumed by
OpenWatch and is frozen under v1 semver discipline independent of the
binary version (see [API Versioning](#api-versioning)).

---

## Version Format

### Standard Format

```
MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]
```

**Examples**:

- `0.1.0`: Initial development release
- `0.2.0`: New features added
- `0.2.1`: Bug fix
- `1.0.0-alpha.1`: First alpha of production release
- `1.0.0-beta.2`: Second beta
- `1.0.0-rc.1`: Release candidate
- `1.0.0`: Production release

### Version Components

| Component      | Description            | When to Increment                                                                                  |
| -------------- | ---------------------- | -------------------------------------------------------------------------------------------------- |
| **MAJOR**      | Breaking changes       | `api/` signature change, atomicity-contract change, rule-schema break, CLI flag removal            |
| **MINOR**      | New features           | New handler, new CLI subcommand, new output format, new capability probe (backward-compatible)     |
| **PATCH**      | Bug fixes              | Backward-compatible bug fixes, security patches, doc-only corrections                              |
| **PRERELEASE** | Pre-release identifier | `alpha.N`, `beta.N`, `rc.N` for testing phases                                                     |
| **BUILD**      | Build metadata         | Optional: build date, commit SHA, CI build number (injected via `-ldflags`)                        |

**Atomicity-contract changes are MAJOR by default.** Only the named,
founder-approved pre-1.0 exceptions below change that release rule. A change to the
`Capture → Apply → Validate → Commit/Rollback` semantics is a breaking
change. That includes a change to which handler is `Capturable: true`, a
change to what `PreState` records, and a change to evidence-envelope shape,
even if no Go signature moves.

---

## Current Version

| Property         | Value             |
| ---------------- | ----------------- |
| **Version**      | `0.1.0`           |
| **Codename**     | Sentinel          |
| **Status**       | Development       |
| **Release Date** | 2026-05-13        |

---

## Codenames

Major releases (X.0.0) receive codenames for marketing and easy reference.
The theme is **guardianship / protective infrastructure**, reflecting
Kensa's role as the compliance and atomicity guardian of a Linux fleet.

| Version | Codename     | Theme                                | Status        |
| ------- | ------------ | ------------------------------------ | ------------- |
| 0.x.x   | **Sentinel** | The watchful guardian, dev cycle     | Current       |
| 1.0.0   | TBD          | -                                    | Planned       |
| 2.0.0   | TBD          | -                                    | Future        |

**Codename Guidelines**:

- Names should evoke protection, watchfulness, or durable defensive
  infrastructure (matching the product purpose)
- Single word, easy to pronounce
- No trademark conflicts in the security / compliance / infrastructure space
- Alphabetical progression encouraged (but not required)

**Suggested Future Codenames** (guardianship theme):

- Aegis, Anchor, Bastion, Beacon, Bulwark, Citadel, Fortress, Ironclad,
  Keep, Rampart, Stronghold, Tower, Vanguard, Vault, Watchtower

---

## Single Source of Truth

### VERSION File

The canonical version is stored in `/VERSION` at the repository root.

**Format**:

```
0.1.0
```

The file contains the version string followed by a single trailing
newline (POSIX text-file convention). Shell command substitution
(`$(cat VERSION)`) strips the trailing newline, so the `-ldflags`
injection and `git tag -a "v$(cat VERSION)"` produce a clean version
token without further processing.

### Version Propagation

All other version references are derived from the `VERSION` file at build
time. Kensa ships **five binaries** (`kensa`, `kensa-fuzz`,
`kensa-validate`, `kensa-keygen`, `kensa-systemd-helper`) and all five
report the same version string from `--version` / `-V`:

| Location                                  | How Updated                                                                |
| ----------------------------------------- | -------------------------------------------------------------------------- |
| `VERSION`                                 | Manual edit (source of truth)                                              |
| `cmd/kensa/main.go` (`version` var)       | `-ldflags "-X main.version=$(cat VERSION)"` injection at `go build`        |
| `cmd/kensa-fuzz/main.go` (`version` var)  | same                                                                       |
| `cmd/kensa-validate/main.go`              | same                                                                       |
| `cmd/kensa-keygen/main.go`                | same                                                                       |
| `cmd/kensa-systemd-helper/main.go`        | same                                                                       |
| Git tags                                  | Created from VERSION content (`v$(cat VERSION)`)                           |
| RPM `kensa-$(cat VERSION)-N.fcXX.rpm`     | RPM spec reads VERSION                                                     |
| Tarball `kensa-$(cat VERSION).tar.gz`     | Make target reads VERSION                                                  |
| `kensa --version` output                  | Injected at build; falls back to `dev` if `-ldflags` not used (local dev)  |
| Evidence envelope `KensaVersion` field    | Injected at build; reads same `main.version` symbol                        |

### Reading Version in Code

**Go** (per-binary `cmd/*/main.go`):

```go
// version is set by -ldflags "-X main.version=$(cat VERSION)".
// Default "dev" lets `go run ./cmd/kensa` work for local development
// without invoking make.
var version = "dev"

func printVersion() { fmt.Printf("kensa %s\n", version) }
```

**Shell / Makefile**:

```bash
VERSION := $(shell cat VERSION)
LDFLAGS := -ldflags "-X main.version=$(VERSION)"

build:
    CGO_ENABLED=0 go build -tags netgo $(LDFLAGS) -o bin/kensa ./cmd/kensa
    CGO_ENABLED=0 go build -tags netgo $(LDFLAGS) -o bin/kensa-fuzz ./cmd/kensa-fuzz
    CGO_ENABLED=0 go build -tags netgo $(LDFLAGS) -o bin/kensa-validate ./cmd/kensa-validate
    CGO_ENABLED=0 go build -tags netgo $(LDFLAGS) -o bin/kensa-keygen ./cmd/kensa-keygen
    CGO_ENABLED=0 go build -tags netgo $(LDFLAGS) -o bin/kensa-systemd-helper ./cmd/kensa-systemd-helper
```

---

## Pre-release Versions

### Alpha (`-alpha.N`)

- **Purpose**: Internal testing, feature incomplete
- **Stability**: Unstable, frequent breaking changes
- **Audience**: Hanalyx engineers + sister-repo (OpenWatch) integrators only
- **Example**: `0.2.0-alpha.1`, `0.2.0-alpha.2`

### Beta (`-beta.N`)

- **Purpose**: External testing on throwaway fleets, feature complete
- **Stability**: Atomicity contract holds; cosmetic bugs expected
- **Audience**: Design partners with explicit Hanalyx engagement
- **Example**: `0.2.0-beta.1`, `0.2.0-beta.2`

### Release Candidate (`-rc.N`)

- **Purpose**: Final testing before release
- **Stability**: Production-ready candidate; atomicity contract verified
  end-to-end on real hosts via `kensa-fuzz`
- **Audience**: All users willing to test
- **Example**: `0.2.0-rc.1`, `0.2.0-rc.2`

### Pre-release Progression

```
0.1.0 (current stable)
  |
  v
0.2.0-alpha.1 --> 0.2.0-alpha.2 --> 0.2.0-alpha.N
  |
  v
0.2.0-beta.1 --> 0.2.0-beta.2 --> 0.2.0-beta.N
  |
  v
0.2.0-rc.1 --> 0.2.0-rc.2
  |
  v
0.2.0 (new stable)
```

---

## Version Lifecycle

### Development Phase (0.x.x): Sentinel

Current phase. Indicates:

- Active development; M7 (production hardening) in progress
- `api/` is frozen at v1 semver for OpenWatch consumption (see [API
  Versioning](#api-versioning) below); the rest of the surface may
  evolve
- Rule schema, CLI flags, and output formats may change between MINOR
  versions with deprecation warnings
- Not yet recommended for unsupervised production fleets; design-partner
  deployments only

**Rules during 0.x.x**:

- MINOR bump for new handlers, new CLI subcommands, new output formats,
  new capability probes
- PATCH for bug fixes only
- Breaking changes to non-`api/` surface allowed in MINOR bumps **with
  CHANGELOG entry and one-version deprecation warning**
- Breaking changes to `api/` require a major bump (`1.0.0` or later); the
  `api/` contract is the load-bearing commitment to OpenWatch
- **Pre-1.0 exception, founder-approved 2026-09-20, one change at a
  time.** During 0.x, a *corrective* `api/` behavior change may ship in a
  MINOR bump: one that moves no Go signature, adds no field and removes
  none, and changes what an existing value means only to stop it stating
  something false. It is not a general license to change value semantics.
  Each use needs its own founder approval, and the release that carries it
  must document three things: the compatibility assessment (which consumers
  are known, what each sees, and what remains unassessed), the operator-
  visible effect, and any migration a consumer must perform. Written
  clearance from OpenWatch is required and is evidence for OpenWatch only;
  it does not establish compatibility for any other consumer of `api/`.
  The first use is v0.11.0, where a failed apply step reports
  `rollback_failed` instead of `rolled_back` because `rolled_back` claimed
  a restoration the engine had not performed. This is an exception granted
  for the 0.x line, not a reading of the rule above; at 1.0 and later such
  a change is MAJOR.
- **Pre-1.0 exception for refusing unsafe recovery dispatch,
  founder-approved 2026-09-26, one change; approved as MINOR, then amended
  by the founder to PATCH for v0.11.1.** During 0.x, a change may ship in a
  PATCH release that causes crash recovery to *decline* restoration it
  previously attempted, although the atomicity rule above makes such a
  change MAJOR and PATCH is otherwise reserved for bug fixes. It qualifies only when every one of these holds: it refuses
  only when the persisted journal and pre-state bundle cannot establish,
  one to one, which handler restores which step, and it changes nothing
  about how an accepted step is restored; a refused transaction records no
  terminal status, and its journal entry and pre-states stay intact; every
  refusal is reported to the operator with its reason, and the recovery
  command's exit status says so; and the release documents the
  operator-visible effect, including the exit-status change and the risk of
  a long-lived open entry. It does not cover a change to how a restoration
  is performed, which steps of a valid bundle are restored, or any `api/`
  value or field. The one-release advance notice usually given for a
  pre-1.0 breaking change was waived for this change: delaying it would
  prolong recovery dispatch without established step identity, including a
  panic on an unregistered mechanism. This is an exception granted for the
  0.x line, not a reading of the atomicity rule; at 1.0 and later such a
  change is MAJOR.
- **Pre-1.0 exception for authenticated rollback results, founder-approved
  2026-10-19, one change.** The planned v0.13.0 is a **breaking pre-1.0
  release** for PT-04.1. It may introduce evidence schema `"v2"` and reject
  legacy v1 evidence by default in the CLI, without requiring v1.0.0.
  The envelope schema version remains distinct from the Kensa release number.
  v2 uses a distinct signature domain tag and authenticates rollback results;
  historical v1 verification bytes and stored evidence remain unchanged.
  Older verifiers reject v2. CLI legacy acceptance requires
  `--accept-legacy-v1`, a valid signature and the mandatory warning that
  rollback results are not authenticated. The API's cryptographic `Valid`
  meaning is unchanged. Release notes must call v0.13.0 breaking, identify
  assessed and unassessed consumers, and give verifier-before-producer
  upgrade guidance. Keep historical evidence; do not rewrite or re-sign it.
  This exception covers only this schema transition and CLI acceptance policy.
  It permits no other frozen API or transaction-behavior change. Existing
  notice requirements remain in force except for this PT-04.1-only advance
  notice exception: v0.13.0 may introduce this schema and CLI-policy change
  without a prior one-version or full-MINOR-cycle warning. Publish migration
  guidance and notify the identified affected consumers before release and
  producer upgrades. Record the audience, delivery channel, notice date and
  earliest eligible release date before publication. This exception does not
  waive the mandatory legacy warning, compatibility assessments, verifier-first
  rollout, retained v2 verification after producer rollback, or any artifact
  and release-authorization gate. V1 verification remains available through
  explicit legacy acceptance; no later removal is authorized by this exception.
  No review, verification, artifact or founder-acceptance gate is relaxed.
  This designation authorizes neither product implementation nor publication.
- **Draft cancellation restoration exception, approval dated 2026-12-04;
  pending implementation and release review.** The founder approved a
  separate change-specific pre-1.0 exception for four corrective changes,
  and on 2026-12-07 widened the first and added a fifth.
  Later technical review narrows the implementation as stated below; those
  technical rulings are not additional founder approval. Subject to the
  existing gates, the approved changes may ship in a pre-1.0 MINOR release:

  1. Restore an unsuccessful Apply only for internally qualified handlers
     with complete capture and acknowledged completion. During a run, no
     production handler is enabled in this release; only a test fixture
     uses the path. **Widened on 2026-12-07:** a manual kensa rollback
     --txn of a run's own outcome restores, for production handlers, the
     steps left pending, whether its deadman covered them or their
     completion was lost and then acknowledged, including a step whose
     Apply failed. A lost completion is restored only after the operator's
     quiescence acknowledgment. Each pending step's captured pre-state must pass
     recovery's validator (its identity check, against the recorded steps
     and the journal's intent), and the restore runs through the handler's own
     Rollback. Any other pending step refuses before any change. Closing
     such a record as applied without restoring it is not authorized.
  2. Allow TransactionResult.Error on rollback_failed and partially_applied,
     and on a resolved outcome whose cleanup failed, including rolled_back,
     committed, staged and recovered. Preserve the truthful physical outcome.
  3. Recovery selects unfinished entries without a terminal row, and also
     resumes a restoration it wrote itself: a rollback_failed or errored
     outcome recorded by recovery with steps still pending. A run's own
     terminal outcome is never selected by recovery; it remains an operator
     decision through manual rollback.
  4. Let admitted work finish within bounded grace after cancellation or
     deadline expiry. Cancellation stops new work. Restoration and recording
     retain owned contexts; no new active-caller compensation deadline is
     imposed and each post-cancel inverse gets its own bound.
  5. **Added on 2026-12-07:** one unfinished transaction per host. New
     remediation, plan execution and manual rollback on a host are refused
     while any other transaction on that host is unfinished. Internal
     migration 4 refuses, changing none of its contents, a store that holds transactions
     interrupted under v0.13.0 or earlier.

  **Implementation narrowed by technical review:** only the uncertain step
  is skipped; earlier eligible steps retain their compensation. Caller-supplied
  unclassified transports keep the failed-step skip. Recorded unknown
  quiescence refuses default open-entry recovery and manual rollback.
  Explicit paired --txn and --acknowledge-quiescence flags clear one entry's
  unknown flag, storing an unsigned timestamp rather than an audit event.
  For an outcome recovery wrote with steps pending, the acknowledgment
  resumes its restoration; for any other terminal entry it performs no
  restoration, and the operator then uses manual rollback. Resolve by UUID even when stored host identity
  is empty; refuse a conflicting known host. No host wiring is repaired.
  Recovery refuses an interrupted entry without a terminal row and without a
  stored host, through both the CLI and the library; supplying a host cannot
  establish that identity. Before this change, library recovery called with
  no host filter restored such an entry over the caller's connection.
  Open PREPARE entries retain their records and explicitly linked session.
  Terminal outcomes remain prunable with atomic journal/marker deletion, with
  two exceptions: an exact durable deadman identity that can still gate the
  host, retained until the identity is cleared; and a rollback_failed or
  errored outcome with pending steps and an open journal entry, whose
  pre-states restore it. Each keeps its row, recovery data and linked
  session.
  ExecutePlan journals intent and takes the existing recovery fence, returning
  temporary ErrRecoverActive on contention before mutation.
  Never cancel a failure-path timer while any admitted effect is unrestored
  or uncertain. Persist an arming sentinel before remote Arm, replace it with
  exact scheduler identities before first Apply, and never clear admission from
  a computed fire time. Clear only after the owning path confirms cancellation
  or after explicit acknowledgment whose host-check precondition is stated.
  Detection-marker writes and failed-arm cleanup own independent budgets
  outside the fire-window clamp. Unconfirmed arm cleanup is unsafe.
  Report shortfalls as diagnostics, not Error without an actual failure or
  cutoff; do not warn about a clamped phase on an uncanceled commit. Keep the
  120-second default. A controller crash after the durable arming sentinel can
  leave a conservative timer gate; explicit acknowledgment releases it.

  This scope adds no public signature or field and changes neither
  `Capturable`, the capture payload nor the evidence schema. Apart from
  item 5, it does not authorize new initial policy refusals, a remote job owner, durable
  manual-restore identity, or the separate change to runner and detection
  errors on cancellation.
  The release notes must include the consumer compatibility assessment
  (OpenWatch, the CLI and unassessed consumers), operator-visible effects
  and migration guidance, including the internal store upgrade and
  downgrade restrictions. OpenWatch's written clearance is required and
  applies only to OpenWatch. The full independent Red review and a second
  independent review, existing notice requirements and founder release
  acceptance remain required. This draft grants no merge or release permission, selects no
  release version and approves no other change.
- **Pre-1.0 exception for the `refused` status, founder-approved
  2026-12-09, v0.14.0.** `TransactionStatus` gains `refused`, `api` gains
  `ErrRefused`, and a `Refused` event kind with `RefusedData` replaces
  `RolledBack` for these transactions. A transaction ends `refused` when
  its first step's handler declined before changing anything, the step's
  completion is known, and, for a step whose state Kensa captures, the
  engine's read-back of the step equals its captured pre-state. For a step
  Kensa cannot capture (the grub mechanisms), nothing is read back and the
  status rests on the handler refusing before any change. Its signed
  decision is `refused`, `HostUnchanged` is true and `Error` is nil; a
  refusal that cannot keep all three stays `rollback_failed`, or becomes
  `errored` when its evidence cannot be signed or recorded. The converted
  refusals were reported as `rollback_failed` with `HostUnchanged` false and
  a `RolledBack` event, although nothing was applied or rolled back. They
  are: the audit_rule_set duplicate-rule and conflict guard, including the
  refusals when the facts it compares cannot be read; grub_parameter_set
  and grub_parameter_remove on a host that cannot be armed; the identity
  refusals of sysctl_set, mount_option_set and kernel_module_disable, in
  agent mode only; and the agent's restorability-gate refusals before
  Apply. A manual rollback of a refused transaction is refused before any
  change. Refusals at a later step, path-guard refusals inside shell
  commands, capture-phase refusals and admission refusals are unchanged,
  and other refusals not listed here may report either status. Records
  already in a store are not rewritten. This adds a value to a documented
  closed set, so it is not the corrective exception above; it is granted
  for this change only, as `staged` was added in v0.8.0. Compatibility:
  OpenWatch maps an unknown status to `failed`, flagged as unrecognized,
  and a CI check fails its build on a Kensa module with an unmapped status;
  its written clearance sets four conditions, which Kensa's tests assert,
  and it maps `refused` before it moves to v0.14.0. Kensa's own verifier
  verifies a refused envelope as any signed one. Other `api/` consumers are
  unassessed. A consumer that switches on `TransactionStatus` or
  `EventKind` adds a `refused` branch: the host is unchanged, there is
  nothing to roll back, and the rule is still not compliant. No stored data
  migrates.
- **Corrective exception, remediation cancellation error, founder-approved
  2026-12-09, one change.** A use of the 2026-09-20 corrective `api/`
  exception above. Both `api.Kensa.Remediate` and
  `pkg/kensa.Service.RemediateWithProgress` check for cancellation after
  connecting and before dispatch. The API also checks at entry. After
  dispatch it preserves a custom scanner's error.
  - With the shipped runner, cancellation that stops requested work
    returns `ctx.Err()` itself. Some calls previously returned nil.
    Cancellation before dispatch or during host detection gives a nil
    result. The runner discards incomplete detection data.
  - After detection the result keeps each transaction the engine
    returned, its Status and any envelope. This preserves evidence
    without checking its signature.
  - **Approved by name:** a rule that never started gets no result entry
    and no persisted errored history row. In two tests with a real store
    and simulated hosts, the previous code recorded an errored row for the
    unstarted second rule. One test canceled during Apply and the other
    canceled after a commit.
  - An initial rule check interrupted by the context gives no verdict, and its
    rule gets no entry. A canceled post-run recheck retains its earlier entry
    and revises that pass outcome to an error.
  - **The last-rule exception:** when the last rule's transaction ends
    committed or staged, or a check that finished before the context ended
    finds it already compliant, cancellation adds no error. The call
    error is nil unless the engine returned a separate error with the final
    transaction. The runner returns that error unchanged. A nil error does
    not prove the context stayed live.

  The change moves no signature and adds no field or sentinel. It
  authorizes no automatic rollback or replay of committed rules.
  OpenWatch's written clearance applies only to OpenWatch. It has three
  conditions:
  - its own work lands before its `go.mod` moves to the release that carries
    this change;
  - that release also carries the partial-result change;
  - the contract statements are asserted by tests: the last-rule exception
    is defined by the final Status, a nil error does not prove the context
    was live, Status is authoritative, and each envelope is nil or names its
    own transaction.

  The release notes carry the compatibility assessment, the
  operator-visible effect and the migration: a consumer keeps the result on
  a context error. This grants no merge or release permission.
- No long-term support commitment for 0.x lines

### Production Phase (1.x.x+)

Assigning v1.0.0 requires explicit founder acceptance of product stability.
A breaking pre-1.0 release does not satisfy that gate.

Indicates production-ready software:

- Stable `api/`, rule schema, evidence envelope, CLI flag surface
- Atomicity contract verified end-to-end and published in the operator
  guide
- Breaking changes only in MAJOR versions
- Security patches backported to previous MINOR for at least 12 months
- Clear deprecation policy with minimum 2-MINOR-version notice

**Rules for 1.x.x+**:

- MAJOR: Breaking changes (with migration guide + spec diff)
- MINOR: New features (backward compatible)
- PATCH: Bug fixes and security patches
- Deprecation warnings before removal

---

## Release Process

### Tagging

Kensa releases are git tags of the form `v$(cat VERSION)`. Pushing a `v*`
tag triggers `.github/workflows/release.yml`, which runs GoReleaser per
`.goreleaser.yaml` and publishes the GitHub Release with its artifacts.
The tag push IS publication; there is no separate publish step and no way
to preview it, so everything below the tag line is a point of no return.

```bash
# 1. Bump VERSION on a release branch
echo "0.11.0" > VERSION

# 2. Update CHANGELOG.md: stamp ## Unreleased as ## v0.11.0 (<date>) and
#    keep an empty ## Unreleased above it. Update the README version lines.
$EDITOR CHANGELOG.md README.md

# 3. Open a release PR; `make docs-check` verifies VERSION, CHANGELOG and
#    README agree. Pull-request CI does NOT run the release snapshot or
#    govulncheck jobs: both are gated to `schedule` and `workflow_dispatch`
#    and show as skipped on the PR.
git checkout -b chore/release-v0.11.0
git add VERSION CHANGELOG.md README.md
git commit -m "chore(release): v0.11.0"
git push -u origin chore/release-v0.11.0
gh pr create --title "chore(release): v0.11.0" --body "..."

# 4. Dispatch CI on the candidate branch and require it green on EVERY
#    job, including "Release snapshot" (builds every artifact, no publish,
#    no sign) and "Vulnerability Scan (govulncheck)". Record the run id and
#    confirm its head SHA is the candidate. This is the packaging gate; a
#    green pull-request run is not.
gh workflow run ci.yml --ref chore/release-v0.11.0
gh run list --workflow ci.yml --branch chore/release-v0.11.0 --event workflow_dispatch --limit 1

# 5. After PR merge and founder release acceptance: tag the merge commit.
#    The workflow refuses to run without GPG_PRIVATE_KEY, GPG_PASSPHRASE,
#    COSIGN_PRIVATE_KEY and COSIGN_PASSWORD. Nothing checks that the tag
#    matches VERSION; the tag name alone sets the published version.
git checkout main && git pull --ff-only
git tag -a "v0.11.0" -m "Release v0.11.0 — Sentinel"
git push origin "v0.11.0"

# 6. GoReleaser has changelog generation disabled, so the release page is
#    published with an EMPTY body. Set it from the CHANGELOG section after
#    the workflow finishes, and check the extracted notes are not empty
#    first (see the sed note above).
sed -n '/^## v0.11.0/,/^## v[0-9]/p' CHANGELOG.md | sed '$d' > /tmp/notes.md
test -s /tmp/notes.md && gh release edit v0.11.0 --notes-file /tmp/notes.md
```

What a release publishes, all signed: rpm and deb for linux/amd64 and
linux/arm64, a noarch `kensa-rules` rpm and deb, binary tarballs, `with-rules`
air-gap tarballs, a CycloneDX SBOM, and a sha256 checksums file with a cosign
signature over it. The GPG signing key is the Hanalyx LLC key in `KEYS`;
the checksums signature uses the Kensa cosign key, also in `KEYS`.

Use `sed` for the range, not `awk`. An awk range whose end pattern also
matches its start line opens and closes on that one line, so
`awk '/^## v0.2.0/,/^## v[0-9]/'` emits only the heading and the trailing
`sed '$d'` then deletes it. The result is an empty notes file and a release
page with no body, published without an error. A `sed` range never
terminates on its start line. Check the output is not empty before tagging.

Go consumers such as OpenWatch import the `api/` package via
`go get github.com/Hanalyx/kensa@v0.x.y` against the tag, independent of
the packages. Operators install the signed rpm or deb; building from source
per `README.md` remains supported but is not the shipped path. This section
said the 0.x line ships source-only until v0.11.0, which was untrue from
v0.2.0 on.

### Commit Message Format

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <description>

[optional body]

[optional footer(s)]
```

**Types that imply releases:**

| Type        | Release | Example                                                            |
| ----------- | ------- | ------------------------------------------------------------------ |
| `feat`      | MINOR   | `feat(handler/auditruleset): add capture + rollback`               |
| `fix`       | PATCH   | `fix(engine): persist apply Steps so rollback can find them`       |
| `perf`      | PATCH   | `perf(scan): parallelize rule evaluation`                          |
| `feat!:`    | MAJOR   | `feat(api)!: rename ScanResult.Hosts → ScanResult.Results`         |

**Types that DO NOT trigger releases:**

- `docs`, `style`, `chore`, `refactor`, `test`, `build`, `ci`

**Breaking changes** (always MAJOR, regardless of type):

```
feat(api)!: drop deprecated TransactionResult.Detail field

BREAKING CHANGE: api.TransactionResult.Detail removed in v1.0.0.
Callers must read per-step detail from TransactionResult.Steps[i].Detail.
```

For atomicity-contract-affecting changes (engine, capture, rollback, or any
handler's `Capturable: true` claim), the commit type alone does not determine
the version bump. A `fix:` commit that narrows the atomicity contract is still
a MAJOR bump.

### Hotfix Process

For critical fixes to released versions:

```bash
# Create hotfix branch from tag
git checkout -b hotfix/0.1.1 v0.1.0

# Make fix; bump patch version
printf '0.1.1' > VERSION

# Commit + tag
git add VERSION
git commit -am "fix(engine): critical atomicity bug — pre-state not loaded for capturable handlers"
git tag -a "v0.1.1" -m "Hotfix v0.1.1"

# Merge back to main, push tags
git checkout main
git merge hotfix/0.1.1
git push origin main --tags
```

---

## API Versioning

The Go package `api/` (`github.com/Hanalyx/kensa/api`) is the public
contract consumed by **OpenWatch** and any future fleet-orchestration
layer. It is held to a stricter discipline than the binary version:

| Property                              | Rule                                                                   |
| ------------------------------------- | ---------------------------------------------------------------------- |
| Module path                           | `github.com/Hanalyx/kensa/api`                                         |
| Stability commitment                  | Frozen at v1 semver from kensa 0.1.0 onward                            |
| Breaking change → kensa version bump  | Always MAJOR (kensa 1.0.0+ for any `api/` removal or signature change) |
| Additive change                       | MINOR: new fields with zero-value-safe defaults, new types, new methods |
| Internal packages (`internal/*`)      | No stability commitment; refactor freely                               |

OpenWatch pins to a kensa minor line and follows the kensa CHANGELOG for
deprecation notices. A kensa MAJOR bump signals that OpenWatch needs an
explicit migration before consuming the new version.

The CLI flag surface is **separately versioned** from `api/`. CLI
breakages are MAJOR unless a named pre-1.0 exception above applies. The
`api/` package remains the load-bearing external contract.

### Evidence Envelope

The signed evidence envelope (`api.EvidenceEnvelope`) has its own
schema-version field (`SchemaVersion`) which is independent of the
Kensa version. In v0.12.0 the envelope schema is `"v1"`. A schema bump
requires a Kensa MAJOR unless a named pre-1.0 exception applies. PT-04.1
may introduce `"v2"` in the planned breaking pre-1.0 release v0.13.0 under
the exception above. That release does not imply product stability or
authorize v1.0.0.

### Rule Schema

The canonical rule YAML schema is at `V1` (see `docs/guide/06-rule-authoring.md`
and the `kensa-validate` binary). A rule-schema break is a kensa MAJOR.

---

## Version Display

### CLI

All five binaries support `--version` and `-V`:

```
$ kensa --version
kensa 0.1.0

$ kensa-fuzz --version
kensa-fuzz 0.1.0

$ kensa-validate --version
kensa-validate 0.1.0

$ kensa-keygen --version
kensa-keygen 0.1.0

$ kensa-systemd-helper --version
kensa-systemd-helper 0.1.0
```

Verbose form (with build metadata when injected):

```
$ kensa --version --verbose
kensa 0.1.0
  build:   2026-05-13T14:22:01Z
  commit:  402eded4
  go:      go1.26.1 linux/amd64
  tags:    netgo
```

### Evidence Envelope

Every signed evidence envelope records `KensaVersion` so audit trails
identify which binary produced the result:

```json
{
  "SchemaVersion": 1,
  "KensaVersion": "0.1.0",
  ...
}
```

### `kensa info`

The `kensa info` subcommand prints the runtime version, build flags,
configured signing key fingerprint, and rule-corpus path. Operators
include `kensa info` output in support bundles.

---

## Compatibility Matrix

| Kensa Version | Go Toolchain | Target Linux                         | Build Constraints                  | OpenWatch Compat        |
| ------------- | ------------ | ------------------------------------ | ---------------------------------- | ----------------------- |
| 0.1.x         | Go 1.26.1+   | RHEL 8/9/10, Ubuntu 22.04/24.04, Alpine 3+ | `CGO_ENABLED=0`, `-tags netgo` | Any 0.x line (api/ v1)  |
| 1.0.x         | TBD          | TBD                                  | `CGO_ENABLED=0`, `-tags netgo`     | api/ v1 (frozen)        |

Static linkage discipline (no glibc floor, runs on musl) is enforced by
the `build-static-verify`, `build-portability-glibc228`, and
`build-portability-alpine` CI jobs and is part of the version
commitment, not negotiable per-release.

---

## Breaking Change Policy

### What Constitutes a Breaking Change

- **Atomicity contract**: change to capture sufficiency, rollback
  semantics, or what state a `Capturable: true` handler records
- **`api/` package**: any signature change, type removal, or behavior
  change visible to OpenWatch
- **Rule schema**: any new required field, removed field, or changed
  field semantics
- **Evidence envelope**: any change to signed fields or signature
  algorithm
- **CLI flag removal**: removing a flag, changing a flag's type, or
  changing a subcommand's exit-code semantics
- **Default behavior**: changing what happens with no flags set (e.g.,
  default rules directory, default output format)
- **Wire protocol**: protobuf message changes that break the agent
  handshake

### Deprecation Process

1. **Announce**: CHANGELOG entry + stderr warning when deprecated path used
2. **Warn**: One full MINOR cycle of stderr warnings
3. **Duration**: Minimum 2 MINOR versions before removal
4. **Remove**: Only in next MAJOR version

Example deprecation timeline:

```
v0.3.0 — `--format` deprecated in favor of `--output` (warning added)
v0.4.0 — `--format` still works (warning continues)
v0.5.0 — `--format` still works (warning continues, last MINOR with it)
v1.0.0 — `--format` removed
```

Operators can suppress deprecation warnings with
`KENSA_NO_DEPRECATION_WARNINGS=1`.

---

## Planned Releases

| Version | Codename | Target  | Key Features                                                                                       |
| ------- | -------- | ------- | -------------------------------------------------------------------------------------------------- |
| 0.1.0   | Sentinel | 2026-05-13 | First versioned release after rename from `kensa-go`. M1..M6 complete; M7 in progress. End-to-end atomicity validated on RHEL 9.6. Five binaries shipped, all statically linked. |
| 0.2.0   | Sentinel | TBD     | `--rules-dir` default-resolution (`/usr/share/kensa/rules`); grub deadman wiring; Phase 4 handler ports onto `kensa-systemd-helper` D-Bus primitives; first-principles tests for the ten currently-untested handlers. |
| 0.3.0   | Sentinel | TBD     | LL Phase 5 (AUDIT_NETLINK), LL Phase 6 (direct kernel IO sketches), expanded capability probes.    |
| 1.0.0   | TBD      | TBD     | Production-ready: atomicity contract published + signed, full rule corpus parity verified, OpenWatch v1 integration GA, multi-host orchestration. |

---

## Version History

| Version | Codename | Date       | Notes                                                                                              |
| ------- | -------- | ---------- | -------------------------------------------------------------------------------------------------- |
| 0.1.0   | Sentinel | 2026-05-13 | Initial versioned release. Module path renamed from `github.com/Hanalyx/kensa-go` to `github.com/Hanalyx/kensa`. Five binaries (`kensa`, `kensa-fuzz`, `kensa-validate`, `kensa-keygen`, `kensa-systemd-helper`). 56 Go test packages, 86 Specter specs at tier-threshold coverage, 225 CLI smoke scenarios. |

---

## References

- [Semantic Versioning 2.0.0](https://semver.org/)
- [Keep a Changelog](https://keepachangelog.com/)
- [Conventional Commits](https://www.conventionalcommits.org/)
- `docs/guide/`: operator guide (atomicity contract, rule schema, CLI reference)
- `CHANGELOG.md`: per-release notes

---

## Document History

| Version | Date       | Author | Changes                                                                                |
| ------- | ---------- | ------ | -------------------------------------------------------------------------------------- |
| v0.0.1  | 2026-05-13 | Claude | Initial versioning plan, modeled on the JWTMS template; adapted for kensa multi-binary suite, frozen `api/` v1 contract, and atomicity-contract change discipline. |
