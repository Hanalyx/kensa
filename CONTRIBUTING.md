# Contributing to Kensa

Kensa modifies production Linux systems. A bug here can break customer
infrastructure at 3 AM. The discipline below is not optional.

## Reporting a bug or requesting a change

Open a GitHub issue. For a bug, include: the `kensa` version (`kensa --version`),
the target OS and version, the exact command, the observed behavior, and what
you expected, plus the relevant output (`--format json` where it helps). A
minimal reproduction on a disposable host is worth more than a description.

**Do not report a security vulnerability in a public issue.** Kensa makes
privileged changes to production hosts. Report it through [GitHub private
vulnerability reporting](https://github.com/Hanalyx/kensa/security/advisories/new),
then see [`SECURITY.md`](SECURITY.md) for the response process and the
safe-harbor terms.

## Building and testing

```sh
make build           # canonical build of all five binaries into bin/
make test            # build first, then unit tests; live tests skip without opt-in
golangci-lint run     # lint (CI pins the version)
make spec-sync        # check spec structure and test annotations
make spec-coverage-loopback  # full strict coverage gate on Linux with Docker
```

`make test` runs `make build` first so subprocess tests use a freshly built
`bin/kensa`. Build first before invoking `go test` directly.

Some tests need root and skip under `make test`. Run them with
`make test-root`, which needs Docker. It runs them as root inside a
disposable container with no network. It first builds that container's
image from a pinned Rocky Linux 9 image with the audit and diffutils packages added, which
needs network, so the audit_rule_set tests that drive the real `augenrules`
run there instead of skipping. Never run the test suite as root on
your own machine, for example with `sudo go test`: some tests invoke the
deadman's real commands, such as `systemctl` and `at`, and as root on a
real host those commands run.

Every PR must pass all of these in CI (unit tests, lint, spec coverage, the
build, and the codegen and portability gates) before it can merge. Branch off
`main`, keep the branch up to date before merging (CI re-runs on update), and
open a PR.

## Developer prerequisites

Beyond Go itself (toolchain version pinned in `go.mod`), the build expects:

- **`protoc`** (Protocol Buffers compiler). Required by `make proto` for
  regenerating `internal/agent/wirev1/wire.pb.go` from `wire.proto`. Install a
  matching version from the
  [protocolbuffers/protobuf releases](https://github.com/protocolbuffers/protobuf/releases)
  page (CI uses v25.3; aim for the same or newer) and place the binary on `PATH`.
- **`protoc-gen-go`** (Go bindings plugin). Install with
  `go install google.golang.org/protobuf/cmd/protoc-gen-go@latest`. The version
  is pinned via `tools.go` so everyone regenerates byte-identical output.
  `go install` puts the binary in `$(go env GOPATH)/bin`. Make sure that's on
  `PATH`.

The codegen-drift gate (`make proto-check` + `TestCodegenSync`) fails the build
if the checked-in `wire.pb.go` differs from what `protoc` would produce today.
Run `make proto` after editing `wire.proto`, and commit both files together.

Without `protoc` installed locally, `make test` skips `TestCodegenSync` (with
a clear message). CI installs `protoc` and fails hard if it can't run the gate,
so a missing-locally / passing-in-CI workflow is fine for everyday development.

### Live-host test env vars

Some tests run against a real SSH-able host. They skip by default; set the env
vars below to opt in.

- **`KENSA_TEST_SSH_HOST`**: host (or `host:port`) for SSH integration tests.
  When unset, SSH-dependent tests under `internal/transport/ssh/` skip.
- **`KENSA_TEST_AGENT_MODE=1`**: opt in to the agent-mode live-host parity test
  (`cmd/kensa.TestLiveAgentMode_FilePermissionsParity`). Requires
  `KENSA_TEST_SSH_HOST`, and the SSH user must be able to write
  `~/.cache/kensa/agent-<sha>` on the target. The test creates a temp file under
  the SSH user's `$HOME`, runs `file_permissions` remediate via both the
  direct-SSH and agent-mode paths, and asserts the results match (modulo
  timestamps and transaction IDs).

Without these, `make test` passes cleanly with the live tests shown as `SKIP`
in `-v` output.

## How changes are reviewed

Every change is reviewed before it merges. Review is not optional, because a bug
here breaks production. A reviewer walks through the change, the spec it
satisfies, and the test that exercises its failure path before approving.

The bar scales with blast radius. An ordinary change needs a green CI run and a
reviewer's approval. A change to the transaction engine, a handler's capture or
rollback path, the public `api/` surface, or anything security-sensitive carries
the additional discipline below: two-reviewer approval for rollback handlers,
a real-host atomicity test, and a capture-sufficiency analysis for transactional
rules. None of it is skippable.

## Spec before code

Every component has a `.spec.yaml` in `specs/` with constraints and acceptance
criteria (ACs). Every AC maps to at least one test, annotated with its
`@spec`/`@ac` so the coverage gate can find it. Tests are co-located with the
code they cover (`*_test.go` next to the source). The spec is the contract; the
tests enforce it; the code satisfies the tests.

**Never adjust a test to match code output.** The spec is the source of truth. If
the code diverges from the spec, fix the code. If the spec is wrong, update the
spec first, and that needs approval before the implementation changes.

Run `make spec-sync` before every PR. CI requires 100% acceptance criterion
coverage for each spec in all three tiers. Annotate tests with `@spec` and
`@ac`. To reproduce the coverage gate, run `make spec-coverage-loopback`.
The offline target `make spec-coverage-strict` leaves live parity and ACL
criteria uncovered.

## Two-reviewer review for rollback handlers

Every rollback handler (`internal/handlers/*/rollback.go`) requires:

- A spec-derived integration test that induces a real failure on a real host and
  verifies the rollback restores the exact pre-state.
- Review by two people (different engineers).
- Atomicity verification via `cmd/kensa-fuzz` against all supported OS versions.

Rollback handlers are where the atomicity guarantee lives. The ceremony is
proportional.

## Per-rule capture sufficiency (rule PRs)

Every rule PR with `transactional: true` includes a capture-sufficiency analysis
in the PR description:

```
## Capture Sufficiency Analysis

For each step in the remediation:
  - Step N: <mechanism>
    - Captured state: <what the capture handler records for these params>
    - Adjacent state not captured: <what the handler does NOT record>
    - Is the uncaptured state safe to leave unrestored on rollback? <yes/no/why>
```

Merge is blocked if this section is missing for a `transactional: true` rule.

## Verdict changes

On every pull request, CI scans a stock container of each of the 15 supported
OSes twice: with the base the pull request merges into, and with the merge
result. The images are pinned by digest in `scripts/verdict-images.txt`. The
check **Verdict diff (15 OS)** fails when any rule's verdict changes and no
`Verdict-change` trailer in the pull request's own commits explains it. A pull
request that touches only documentation, specs, Go tests and their `testdata`
(outside `rules/`), the man page or GitHub configuration other than `ci.yml`
skips the scans and passes. Any change under `rules/` scans.

Each leg, **Verdict scan (OS)**, lists the changed verdicts in its job
summary. Nothing is uploaded; run the leg locally (below) for the full output.

When a change is intended, explain it with a trailer in the last paragraph of
one of the pull request's own commit messages, one trailer per change:

```text
Flag non-FIPS SSH ciphers on RHEL 9

Stock RHEL 9 enables non-FIPS ciphers; the check now reports them.

Verdict-change: ssh-ciphers-fips rhel-9 pass->fail
```

- The form is `Verdict-change: RULE OS FROM->TO`, single spaces. `OS` is one
  OS id from `scripts/verdict-images.txt`, or `*` for every OS. `FROM` and
  `TO` are `pass`, `fail`, `skipped`, `error`, or `absent` for a rule that is
  added or removed.
- The commit message is the reason; the job summary shows the commit's short
  sha and subject next to each change it explains.
- Only the commits between the base and the pull request's head count, so a
  trailer already on `main` never explains a later change. A trailer cannot be
  withdrawn by a later commit: amend or rebase the commit that carries it.
- A malformed trailer, or a `Verdict-change:` line outside the message's last
  paragraph, fails the leg with an error.
- A trailer that names an OS and covers nothing fails that OS's leg. A `*`
  trailer that covers nothing on any OS fails the gate. Remove trailers that
  do not apply, or name the OSes instead of `*`.

Maintainers: when squash-merging, set the merge commit's message yourself and
leave the `Verdict-change` trailers out, so none collect in `main`'s history.

A leg that cannot compare, because a scan did not complete or the image pull
or target build failed after three tries, reports an error rather than a
verdict change. No explanation can stand in for a scan; rerun the job.

The comparison measures with the tools of the base commit, not the pull
request's: `scripts/verdict-ci-paths.sh`, `scripts/verdict-ci-leg.sh`,
`scripts/verdict-baseline.sh`, the container helpers,
`scripts/verdict-images.txt` and `kensa-verdicts`. Only the scanner, the rules
and the commit messages come from the pull request. A change to those tools
or to the image pins takes effect for the pull requests after it merges.

To compare verdicts locally, use Docker and a full Git checkout. The script
reads trailers from `BASE..HEAD` and rejects shallow history. For the examples
below, `main` must be an ancestor of `HEAD`. Check with
`git merge-base --is-ancestor main HEAD` (exit 0 means yes).

Use a new or empty output directory for each run. The script refuses to
overwrite an earlier report.

```sh
BASE=main scripts/verdict-ci-leg.sh rhel-9 /tmp/verdicts
```

The leg compares `main` with `HEAD` and writes `report.txt` and the verdict
sets under `/tmp/verdicts`. To measure with the tools of `main`, as CI does,
run the leg from a worktree of `main` with `VERDICT_SUBJECT` set to your
checkout:

```sh
git worktree add --detach /tmp/verdict-tools main
VERDICT_SUBJECT="$PWD" BASE=main /tmp/verdict-tools/scripts/verdict-ci-leg.sh rhel-9 /tmp/verdicts-main
```

## Commit messages

- **Imperative, present tense** in the subject (`fix(check): reject empty stdout`,
  not `fixed` / `fixes`). Keep the first line short; wrap the body.
- The body explains the **mechanism and the why**, the same standard as code
  comments: no planning labels, no chronology, no pointers into untracked docs.
- Name a branch for what the change does (`fix/login-rate-limit`). A permanent,
  resolvable reference is fine: a PR number, an issue number, a CVE.

## Style

- `go fmt` on save; `golangci-lint run` before push.
- `make spec-sync` before push.
- Tests are co-located with the source (`foo_test.go` next to `foo.go`) and carry
  `@spec`/`@ac` annotations that the coverage gate ingests.
- Comments explain why the code is the way it is, in terms a reader who has only
  the code can follow. `make comment-lint` (CI job **Comment lint**) rejects
  planning labels such as `Phase 3` or `Option B` in changed Go comments. Write
  the mechanism instead. A comment that genuinely needs one can carry the
  `planlint:allow` directive.

## Documentation

The front-door docs (`README.md`, `CONTRIBUTING.md`, `CHANGELOG.md`,
`SECURITY.md`) are kept consistent by `make docs-check` (CI job **Docs
consistency**). Run it after touching any of them or `VERSION`.

- **Every user-visible change adds a `## Unreleased` CHANGELOG entry in the same
  PR**: a new flag, a changed default, a fixed verdict. Use the Keep a Changelog
  categories (Added / Changed / Deprecated / Removed / Fixed / Security). Never
  delete the `## Unreleased` heading; stamp it to `## vX.Y.Z (YYYY-MM-DD)` at
  release and open a fresh empty one. The parentheses are deliberate: the
  **Doc style** check rejects the em dash.
- `VERSION` matches the newest stamped CHANGELOG version, and the README states
  the current version. Bump both and refresh the README Status in the release
  PR. Front-door docs carry no stale version string (mark a deliberate historical
  reference with a `docs-check:allow-version` comment on that line).
- Report a security issue via [`SECURITY.md`](SECURITY.md), never a public issue.

Markdown is also checked for writing style by `make docs-style` (CI job **Doc
style**). It fails on em dashes, emojis, AI-speak filler and hype, British
spellings, and prose that reads above the grade gate. The emoji rule also runs
on `.yml`, `.yaml`, and `.json`.

Run `make docs-style` before you push. `scripts/check-doc-style.py` holds the
exact rules and the word lists; read it when you need to know what will fail.

It scans only the Markdown a pull request changes, and it scans those files whole
rather than line by line, so touching a file means clearing anything already
there. Fix the prose rather than suppress the finding. Where a term is genuinely
unavoidable and a maintainer agrees, mark that line with
`<!-- doc-style: allow -->`.

## What gets merged without this discipline

Nothing. A PR that skips the rollback integration test or tries to adjust a test
to match broken code is not merged.
This is the only way the atomicity commitment stays honest.
