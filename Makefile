.PHONY: help build test test-root test-recheck-rollback test-no-pidfd lint comment-lint comment-lint-all cli-smoke spec-sync spec-parse spec-check spec-coverage spec-coverage-strict spec-coverage-loopback spec-ingest spec-graph spec-watch spec-doctor spec-explain manpage manpage-check proto proto-check vuln mod-tidy-check catalog catalog-check rules-validate catalog-baseline docs-check docs-style docs-style-all docs-style-sync parity-containers parity-containers-quick verdict-baseline verdict-diff check-fixtures roundtrip roundtrip-check roundtrip-baseline viewer hooks status clean

help:
	@echo "Kensa — common targets"
	@echo ""
	@echo "  build           Build kensa, kensa-fuzz, kensa-validate, kensa-keygen binaries"
	@echo "  test            Build binaries and run unit tests"
	@echo "  cli-smoke       Run CLI smoke tests (GNU/POSIX exit-code contract)"
	@echo "  lint            Run golangci-lint"
	@echo ""
	@echo "  spec-doctor     Specter health check (needs results from spec-coverage-loopback)"
	@echo "  spec-sync       Check spec structure and test annotations"
	@echo "  spec-parse      Parse and validate .spec.yaml files"
	@echo "  spec-check      Type-check across the spec graph (use STRICT=1 for warnings-as-errors)"
	@echo "  spec-coverage   Generate spec-to-test traceability matrix"
	@echo "  spec-coverage-strict  Offline strict check. Missing live parity and ACL controls fail coverage"
	@echo "  spec-coverage-loopback  Full P-012 CI gate with disposable Docker parity and ACL controls"
	@echo "  spec-ingest     Re-run go test + ingest results into .specter-results.json"
	@echo "  spec-graph      Output dependency graph (FORMAT=dot or FORMAT=mermaid)"
	@echo "  spec-watch      Re-run sync on file changes (development loop)"
	@echo "  spec-explain    Show annotation examples (usage: make spec-explain SPEC=id:AC-NN)"
	@echo ""
	@echo "  manpage         Generate dist/kensa.1 from sources"
	@echo "  manpage-check   Verify dist/kensa.1 is in sync with sources (CI gate)"
	@echo ""
	@echo "  vuln            Run govulncheck against the binary call graph (CI gate)"
	@echo "  mod-tidy-check  Verify go.mod + go.sum match 'go mod tidy' output (CI gate)"
	@echo ""
	@echo "  catalog         Rebuild the benchmark control catalog (dev tool) from catalog/sources/ + rules/"
	@echo "  catalog-check   Gate on coverage regression / new reference drift vs catalog/baseline.json (CI gate)"
	@echo "  catalog-baseline  Refresh catalog/baseline.json after an intended coverage change"
	@echo "  viewer          Regenerate the rule-catalog viewer HTML from rules/ (run after rule changes)"
	@echo ""
	@echo "  docs-style-sync    Check the surface hanalyx.com syncs verbatim (docs/guide + CHANGELOG)"
	@echo ""
	@echo "  parity-containers  Quick tier: scan ubi9/Rocky/AlmaLinux containers, diff verdicts (needs docker)"
	@echo "  parity-containers-quick  Same, one rule subtree, for a fast loop"
	@echo "  verdict-baseline   Scan stock images of every supported OS at COMMIT, one verdict file per OS (OUT=dir; PINS=, REPIN=, REFRESH=1, OS=)"
	@echo "  verdict-diff       Compare two verdict sets; fails on an unexplained change (OLD= NEW=; EXPLAIN=, JSON=1, SUBSET=1)"
	@echo ""
	@echo "  roundtrip          Run rules backwards on a live host: fail -> remediate -> pass -> rollback -> fail (RT_HOST=ip)"
	@echo "  roundtrip-check    Gate the last round-trip run against scripts/roundtrip_baseline.json"
	@echo "  roundtrip-baseline Record the last run as the new baseline (commit the diff)"
	@echo ""
	@echo "  hooks           Install git pre-commit hooks (conflict-marker/fmt/vet/lint/secret guards)"
	@echo "  status          Print + write bin/STATUS.json — machine-readable current release/coverage state"
	@echo ""
	@echo "  clean           Remove build artifacts"

# Install the pre-commit framework hooks into .git/hooks so local commits run
# the same guards CI runs (check-merge-conflict, go-fmt/vet, golangci-lint,
# detect-secrets). Without this, `git commit` bypasses them — which is how a
# stray conflict marker once reached a branch. Run once per clone.
hooks:
	@# pre-commit refuses to install while core.hooksPath is set; unset it
	@# (git then uses the default .git/hooks, where pre-commit installs).
	@git config --unset-all core.hooksPath 2>/dev/null || true
	pre-commit install
	@echo "hooks installed — 'git commit' now runs check-merge-conflict + fmt/vet/lint/secret guards."

# Machine-readable current state, for humans and agents: version, latest tag,
# commits-ahead delta, corpus size, and the per-framework coverage matrix.
# Regenerated on demand (never committed) so it can never go stale.
status:
	@bash scripts/status.sh

# VERSION drives all five binaries' --version output via -ldflags
# injection (see VERSIONING_PLAN.md "Single Source of Truth"). The
# file at the repo root is the authoritative version string; nothing
# else should hard-code a version.
VERSION := $(shell cat VERSION)
LDFLAGS := -ldflags "-X main.version=$(VERSION)"

# Build flags for binary portability:
#   CGO_ENABLED=0  static link, no glibc floor — runs RHEL 8 → 12 → Alpine
#   -tags netgo    force the pure-Go DNS resolver (no getaddrinfo/cgo path)
# Together these let one binary built today run across the supported
# Linux distribution range.
build:
	CGO_ENABLED=0 go build -tags netgo $(LDFLAGS) -o bin/kensa ./cmd/kensa
	CGO_ENABLED=0 go build -tags netgo $(LDFLAGS) -o bin/kensa-fuzz ./cmd/kensa-fuzz
	CGO_ENABLED=0 go build -tags netgo $(LDFLAGS) -o bin/kensa-validate ./cmd/kensa-validate
	CGO_ENABLED=0 go build -tags netgo $(LDFLAGS) -o bin/kensa-keygen ./cmd/kensa-keygen
	CGO_ENABLED=0 go build -tags netgo $(LDFLAGS) -o bin/kensa-systemd-helper ./cmd/kensa-systemd-helper

# Subprocess tests require the current bin/kensa; use the canonical build first.
test: build
	go test ./...

# test-root runs the internal packages as root, so tests that skip as a normal
# user run too. Some of them invoke the deadman's real commands (systemctl, at,
# writes under /var/lib/kensa), so they run only inside a disposable,
# unprivileged container with no network, never as root on a real host. The
# container reads the host's Go toolchain and module cache and keeps its build
# cache to itself. --init keeps the test binary's parent from being PID 1, which
# the pidfd tests read as "reparented to init". TestInvoke_BuildsSudoArgv checks the argv a non-root caller
# builds, so it is skipped here and runs in `make test`. internal/supplychain
# needs git and curl, which the image lacks, and has no root-only test.
#
# The audit_rule_set tests that drive the installed augenrules skip where it
# is missing. Here the pinned image gets the audit package (and diffutils,
# whose cmp augenrules uses) in a build step
# that has network, before the network-less run, and KENSA_REQUIRE_AUGENRULES
# makes those tests fail instead of skip.
ROOT_TEST_IMAGE ?= rockylinux/rockylinux:9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4
ROOT_TEST_AUDIT_IMAGE ?= kensa-test-root-audit:local

test-root: build
	go mod download
	printf 'FROM %s\nRUN dnf -y install audit diffutils && dnf clean all\n' '$(ROOT_TEST_IMAGE)' | docker build -q -t $(ROOT_TEST_AUDIT_IMAGE) -
	docker run --rm --init --network none \
		-v "$$(go env GOROOT)":/goroot:ro -v "$$(go env GOMODCACHE)":/gomod:ro \
		-v "$(CURDIR)":/src -w /src \
		-e GOROOT=/goroot -e GOMODCACHE=/gomod -e GOCACHE=/tmp/gocache \
		-e GOFLAGS=-buildvcs=false -e GOPROXY=off -e GOTOOLCHAIN=local -e CGO_ENABLED=0 \
		-e KENSA_REQUIRE_AUGENRULES=1 \
		$(ROOT_TEST_AUDIT_IMAGE) sh -c 'test "$$(id -u)" = 0 && /goroot/bin/go test -count=1 -skip "^TestInvoke_BuildsSudoArgv$$" $$(/goroot/bin/go list ./internal/... | grep -v "/internal/supplychain$$")'

# test-recheck-rollback drives a clean post-apply re-check FAIL for one rule of
# each mechanism class a container can exercise, over the agent and the shell
# transport, and checks the host ends restored with no deadman left. The tests
# change /etc and queue real at(1) jobs, so they run only as root in this
# disposable container with no network, with atd running. The image adds at(1)
# in a build step that has network.
RECHECK_TEST_IMAGE ?= kensa-test-recheck-rollback:local

test-recheck-rollback: build
	go mod download
	printf 'FROM %s\nRUN dnf -y install at && dnf clean all\n' '$(ROOT_TEST_IMAGE)' | docker build -q -t $(RECHECK_TEST_IMAGE) -
	docker run --rm --init --network none \
		-v "$$(go env GOROOT)":/goroot:ro -v "$$(go env GOMODCACHE)":/gomod:ro \
		-v "$(CURDIR)":/src -w /src \
		-e GOROOT=/goroot -e GOMODCACHE=/gomod -e GOCACHE=/tmp/gocache \
		-e GOFLAGS=-buildvcs=false -e GOPROXY=off -e GOTOOLCHAIN=local -e CGO_ENABLED=0 \
		-e KENSA_RECHECK_ROLLBACK_CONTAINER=1 \
		$(RECHECK_TEST_IMAGE) sh -c 'test "$$(id -u)" = 0 && /usr/sbin/atd && /goroot/bin/go test -count=1 -v -run "^TestRecheckFail" ./internal/engine/'

# test-no-pidfd runs the agent's process-ownership tests with pidfd_open
# answering ENOSYS through a seccomp filter, as a RHEL 8 kernel does. The
# agent then takes its subreaper fallback and Go's os.Process runs in PID mode.
# The container is unprivileged, as the invoking user, with no network.
# KENSA_OWNED_LIVE_NO_PIDFD=1 makes the live-kernel test require the fallback.
test-no-pidfd:
	bash scripts/test-no-pidfd.sh "$(ROOT_TEST_IMAGE)"

# vuln runs govulncheck against the binary call graph. Track S S-005.
#
# Why the GOTOOLCHAIN pin matters: with GOTOOLCHAIN=auto (the default),
# `go run pkg@latest` picks the smallest toolchain that satisfies all
# directives — for govulncheck@latest that means go1.25.x, which then
# can't typecheck source written against go1.26.x. Reading the `go`
# directive from go.mod and pinning GOTOOLCHAIN explicitly forces the
# matching toolchain. Auto-tracks future go.mod bumps.
vuln:
	@TOOLCHAIN=go$$(awk '/^go /{print $$2; exit}' go.mod) && \
	  echo "govulncheck with GOTOOLCHAIN=$$TOOLCHAIN" && \
	  GOTOOLCHAIN=$$TOOLCHAIN go run golang.org/x/vuln/cmd/govulncheck@latest ./...

# mod-tidy-check verifies `go mod tidy` is a no-op against the current
# working tree — i.e., the contributor has already tidied before
# running this. Saves pre-tidy state, runs tidy, diffs against the
# saved state (NOT against HEAD — comparing to HEAD would false-fail
# on intentional in-flight go.mod edits during development).
# Track S S-014.
mod-tidy-check:
	@cp go.mod /tmp/.kensa-go-mod.before
	@cp go.sum /tmp/.kensa-go-sum.before
	@go mod tidy
	@if ! diff -q go.mod /tmp/.kensa-go-mod.before >/dev/null || \
	    ! diff -q go.sum /tmp/.kensa-go-sum.before >/dev/null; then \
	  echo ''; \
	  echo '::error::go mod tidy produced changes — go.mod or go.sum drifted.'; \
	  echo 'Run `go mod tidy` locally and commit the result.'; \
	  diff go.mod /tmp/.kensa-go-mod.before || true; \
	  diff go.sum /tmp/.kensa-go-sum.before || true; \
	  rm -f /tmp/.kensa-go-mod.before /tmp/.kensa-go-sum.before; \
	  exit 1; \
	fi
	@rm -f /tmp/.kensa-go-mod.before /tmp/.kensa-go-sum.before

# cli-smoke runs scripts/cli-smoke.sh — a fast (~5s) end-to-end smoke
# test of the CLI binaries' GNU/POSIX exit-code contract: every
# subcommand --help exits 0, every bad-flag exits 2, etc. No network
# required. Builds binaries first if missing.
cli-smoke:
	scripts/cli-smoke.sh

lint:
	golangci-lint run

# comment-lint fails on planning labels (Phase 3, Option B, ...) in NEW Go
# comments — those added relative to BASE (default origin/main). See the
# "Comments" section of CONTRIBUTING.md.
BASE ?= origin/main
comment-lint:
	go run ./cmd/comment-lint -base $(BASE)

rules-validate: ## validate every rule under rules/ with kensa-validate; any error fails
	go run ./cmd/kensa-validate --rules-dir rules

docs-check: ## verify front-door docs (README/CONTRIBUTING/CHANGELOG/SECURITY) present, well-formed, and version-consistent
	bash scripts/docs_check.sh

docs-style: ## check changed Markdown against the Hanalyx doc style guide (no em dashes, emojis, or AI speak)
	python3 scripts/check-doc-style.py --changed

docs-style-all: ## same check over every tracked Markdown file (for the one-time backlog sweep)
	python3 scripts/check-doc-style.py --all

# docs/guide/ and CHANGELOG.md are synced verbatim to hanalyx.com, which re-runs
# this same check on the result. A finding there blocks a site publish even when
# the current branch never touched the file, so this surface is gated
# unconditionally rather than only when changed (bugs/KN-HP-016).
docs-style-sync: ## check the surface the website syncs verbatim (docs/guide + CHANGELOG)
	python3 scripts/check-doc-style.py docs/guide/*.md CHANGELOG.md

parity-containers: ## quick tier: scan version-matched ubi9/Rocky/AlmaLinux containers and diff verdicts (needs docker)
	bash scripts/container-parity.sh

parity-containers-quick: ## same, one rule subtree, for a fast loop
	bash scripts/container-parity.sh rules/logging

# Stock-image verdict baseline: build Kensa at COMMIT (default HEAD) and scan a
# stock container of every supported OS, one at a time, writing OUT/<os>.json.
# PINS=<earlier OUT> reuses that set's image digests; OS="rhel-9 ubuntu-24.04"
# limits the matrix; REPIN="ids" resolves those OSes afresh under PINS. An OS
# that cannot be scanned is written as a skip.
check-fixtures: build ## run the check fixtures in containers on one OS: OS=<id> [CASE=<regex>] [KENSA=<binary>] (needs docker)
	go run ./cmd/kensa-fixtures -os "$(OS)" -case "$(CASE)" -kensa "$(or $(KENSA),bin/kensa)"

verdict-baseline: ## scan stock images of the supported OS matrix into OUT (needs docker)
	@test -n "$(OUT)" || { echo "usage: make verdict-baseline OUT=dir [COMMIT=sha] [PINS=dir] [REPIN='ids'] [REFRESH=1] [OS='ids']"; exit 2; }
	COMMIT="$(or $(COMMIT),HEAD)" PINS="$(PINS)" REPIN="$(REPIN)" REFRESH="$(REFRESH)" OS="$(OS)" bash scripts/verdict-baseline.sh "$(OUT)"

# Compare two verdict sets with bin/kensa-verdicts. The tool exits 0 (no
# unexplained change), 1 (an unexplained change) or 2 (input error); make
# turns any failure into its own status 2, so the recipe prints the tool's
# status. Scripts that branch on it should run bin/kensa-verdicts directly.
# SUBSET=1 (exactly 1) compares a deliberate subset of the OS matrix.
verdict-diff: ## compare two verdict sets (OLD=dir NEW=dir [EXPLAIN=file] [JSON=1] [SUBSET=1])
	@test -n "$(OLD)" -a -n "$(NEW)" || { echo "usage: make verdict-diff OLD=dir NEW=dir [EXPLAIN=file] [JSON=1] [SUBSET=1]"; exit 2; }
	go build -o bin/kensa-verdicts ./cmd/kensa-verdicts
	@bin/kensa-verdicts diff $(if $(EXPLAIN),-explain "$(EXPLAIN)") -format $(if $(JSON),json,text) $(if $(filter 1,$(SUBSET)),-subset) "$(OLD)" "$(NEW)"; \
	rc=$$?; [ $$rc = 0 ] || echo "kensa-verdicts diff exited $$rc" >&2; exit $$rc

# Round-trip: run each rule backwards through the engine on a live host and
# assert the verdict tracks the state change in both directions. Needs a VM,
# not a container: audit_rule_set cannot capture pre-state in a container, so
# the remediation half never runs there.
RT_HOST ?=
RT_MECH ?= audit_rule_set
RT_OUT ?= bin/roundtrip.json
# One baseline per mechanism. A single shared file cannot work: the gate fails
# on shrinking coverage, so a run of one mechanism would look like a regression
# against a baseline holding another mechanism's rules. audit_rule_set keeps the
# original filename so existing runs and CI wiring are unaffected.
RT_BASELINE = $(if $(filter audit_rule_set,$(RT_MECH)),scripts/roundtrip_baseline.json,scripts/roundtrip_baseline_$(RT_MECH).json)

roundtrip: build ## round-trip every rule of one mechanism on a host (RT_HOST=ip [RT_MECH=...])
	@test -n "$(RT_HOST)" || { echo "set RT_HOST=<ip of a disposable host>"; exit 2; }
	python3 scripts/roundtrip.py --host $(RT_HOST) --mechanism $(RT_MECH) --out $(RT_OUT)

# A single-host run writes RT_OUT; the sharded runner writes one report per
# shard under bin/roundtrip/. Accept whichever exists, so the same target works
# after either, rather than failing on a path the caller did not choose.
RT_REPORTS = $(wildcard bin/roundtrip/shard-*.json) $(wildcard $(RT_OUT))

roundtrip-check: ## gate the last round-trip run against the recorded baseline
	@test -n "$(RT_REPORTS)" || { echo "no round-trip report found; run 'make roundtrip' first"; exit 2; }
	python3 scripts/roundtrip_check.py $(RT_REPORTS) --baseline $(RT_BASELINE)

roundtrip-baseline: ## record the last round-trip run as the new baseline
	@test -n "$(RT_REPORTS)" || { echo "no round-trip report found; run 'make roundtrip' first"; exit 2; }
	python3 scripts/roundtrip_check.py $(RT_REPORTS) --baseline $(RT_BASELINE) --update
	@echo "re-baselined $(RT_BASELINE); commit the diff"

# comment-lint-all scans every tracked .go comment (for an opt-in legacy sweep).
comment-lint-all:
	go run ./cmd/comment-lint -all

FORMAT ?= dot

# Specter 0.16 fails the doctor coverage check until test results are
# ingested. Its hint to run `specter ingest` alone, or to relax strictness,
# does not apply here: results come from the coverage driver.
spec-doctor:
	@test -f .specter-results.json || { \
		echo "spec-doctor: no .specter-results.json. Run 'make spec-coverage-loopback' first, as CI does. 'make spec-ingest' works offline but leaves the real-host criteria uncovered."; \
		exit 2; }
	specter doctor

spec-sync:
	specter sync --strictness annotation

spec-parse:
	specter parse

spec-check:
ifeq ($(STRICT),1)
	specter check --strict
else
	specter check
endif

spec-coverage:
	specter coverage --tests 'tests/**/*_test.go'

# The driver holds a checkout lock from build through strict evaluation
# and cleanup. P-012 requires 100% coverage in all three tiers.
spec-ingest:
	@scripts/strict-coverage.sh

spec-coverage-strict:
	scripts/strict-coverage.sh --strict

# Explicit opt-in. The offline target leaves real-host criteria uncovered.
spec-coverage-loopback:
	scripts/strict-coverage.sh --loopback

spec-graph:
ifeq ($(FORMAT),mermaid)
	specter resolve --mermaid > /tmp/kensa-spec-graph.mmd && \
		echo "Mermaid graph written to /tmp/kensa-spec-graph.mmd (paste into a GitHub PR or Markdown file)"
else
	specter resolve --dot > /tmp/kensa-spec-graph.dot && \
		echo "DOT graph written to /tmp/kensa-spec-graph.dot" && \
		echo "Render with: dot -Tsvg /tmp/kensa-spec-graph.dot > graph.svg"
endif

spec-watch:
	specter watch

spec-explain:
ifndef SPEC
	@echo "Usage: make spec-explain SPEC=spec-id" && \
		echo "   or: make spec-explain SPEC=spec-id:AC-NN" && \
		exit 1
endif
	specter explain $(SPEC)

manpage: build
	@go run man/gen-manpage.go > man/kensa.1
	@echo "wrote man/kensa.1 ($$(wc -c < man/kensa.1) bytes)"
	@mkdir -p dist
	@cp man/kensa.1 dist/kensa.1

manpage-check: build
	@go run man/gen-manpage.go > man/kensa.1.regenerated
	@if ! diff -u man/kensa.1 man/kensa.1.regenerated > /dev/null; then \
		echo "manpage drift detected — committed man/kensa.1 differs from regenerated output"; \
		echo "run 'make manpage' to refresh, then commit man/kensa.1"; \
		diff -u man/kensa.1 man/kensa.1.regenerated; \
		rm -f man/kensa.1.regenerated; \
		exit 1; \
	fi
	@rm -f man/kensa.1.regenerated
	@echo "manpage in sync with sources"

# Regenerate the agent wire-protocol Go bindings from wire.proto.
# Requires `protoc` (install from
# github.com/protocolbuffers/protobuf/releases) and `protoc-gen-go`
# (`go install google.golang.org/protobuf/cmd/protoc-gen-go`, pinned
# via tools.go).
proto:
	@if ! command -v protoc >/dev/null; then \
		echo "protoc not found in PATH; install from github.com/protocolbuffers/protobuf/releases"; \
		exit 1; \
	fi
	@if ! command -v protoc-gen-go >/dev/null; then \
		echo "protoc-gen-go not found; run: go install google.golang.org/protobuf/cmd/protoc-gen-go"; \
		exit 1; \
	fi
	@protoc --go_out=. --go_opt=paths=source_relative internal/agent/wirev1/wire.proto
	@echo "regenerated internal/agent/wirev1/wire.pb.go"

# Verify the checked-in wire.pb.go matches what `protoc` would
# produce today. CI runs this to fail any PR that edits wire.proto
# without regenerating the Go bindings.
#
# Generates into a tempdir and diffs against the committed file —
# the working tree is never mutated by this target. (An earlier
# version had `proto-check: proto` which regenerated in-place; that
# coupled CI reproducibility to clean-checkout state and lost any
# uncommitted edits a developer had on wire.pb.go.)
proto-check:
	@if ! command -v protoc >/dev/null; then \
		echo "protoc not found in PATH; install from github.com/protocolbuffers/protobuf/releases (see CONTRIBUTING.md)"; \
		exit 1; \
	fi
	@if ! command -v protoc-gen-go >/dev/null; then \
		echo "protoc-gen-go not found; run: go install google.golang.org/protobuf/cmd/protoc-gen-go (see CONTRIBUTING.md)"; \
		exit 1; \
	fi
	@tmpdir=$$(mktemp -d) && \
		protoc --go_out="$$tmpdir" --go_opt=paths=source_relative internal/agent/wirev1/wire.proto && \
		if ! diff -q internal/agent/wirev1/wire.pb.go "$$tmpdir/internal/agent/wirev1/wire.pb.go" >/dev/null; then \
			echo "wire.pb.go drift detected — committed file differs from regenerated output"; \
			echo "run 'make proto' to refresh, then commit internal/agent/wirev1/wire.pb.go"; \
			diff -u internal/agent/wirev1/wire.pb.go "$$tmpdir/internal/agent/wirev1/wire.pb.go" | head -40; \
			rm -rf "$$tmpdir"; \
			exit 1; \
		fi; \
		rm -rf "$$tmpdir"
	@echo "wire.pb.go in sync with wire.proto"

# --- Compliance-benchmark catalog (dev tool) ---------------------------------
# kensa-catalog is a dev/CI authoring tool (not shipped). `catalog` rebuilds the
# benchmark control catalog from the vendored sources in catalog/sources/ plus the
# rule corpus; `catalog-check` is the CI gate, failing on coverage regression or
# newly introduced reference drift against catalog/baseline.json. The .db lands in
# bin/ (gitignored) and is fully rebuildable from committed inputs. Re-run
# catalog-baseline after an intended coverage change to refresh the baseline.
CATALOG_DB := bin/kensa-catalog.db

catalog:
	CGO_ENABLED=0 go build -tags netgo -o bin/kensa-catalog ./cmd/kensa-catalog
	@rm -f $(CATALOG_DB)
	./bin/kensa-catalog -db $(CATALOG_DB) build catalog/sources rules

catalog-check: catalog
	./bin/kensa-catalog -db $(CATALOG_DB) check catalog/baseline.json

catalog-baseline: catalog
	./bin/kensa-catalog -db $(CATALOG_DB) baseline > catalog/baseline.json
	@echo "re-baselined catalog/baseline.json"

# Regenerate the rule-catalog viewer (Explorer / Crosswalk / Gallery /
# Spec Sheet) from the current rules/ + catalog verifications. The
# generator lives under docs/research/, which is gitignored — absent in
# a fresh clone or air-gap checkout — so the target no-ops with a note
# rather than failing when it is not present.
viewer:
	@if [ -f docs/research/viewer/generate.py ]; then \
		python3 docs/research/viewer/generate.py; \
	else \
		echo "viewer generator not present (docs/research/ is gitignored) — nothing to regenerate"; \
	fi

clean:
	rm -rf bin/ coverage.txt coverage.html dist/ man/kensa.1.regenerated
