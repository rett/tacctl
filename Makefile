.PHONY: test test-go test-bats test-integration test-e2e test-diff test-pyyaml build \
	coverage gate-go gate-ci bats-all lint lint-sh lint-go lint-man lint-private lint-logger lint-short-yes lint-shared-proc man hooks clean bootstrap doctor release-assets release-verify release-reproduce

BATS := tests/bats/bats-core/bin/bats
BATS_FLAGS ?= --print-output-on-failure
SHELLCHECK ?= shellcheck

# --- bats --jobs: test files run in parallel, the tests of one file in order ---
# Needs GNU parallel; without it bats runs serially (and says why below).
# BATS_JOBS=1 forces a serial run.
BATS_JOBS ?= $(shell nproc 2> /dev/null || echo 1)
ifneq ($(BATS_JOBS),1)
ifneq ($(shell command -v parallel 2> /dev/null),)
BATS_JOBS_FLAGS := --jobs $(BATS_JOBS) --no-parallelize-within-files
endif
endif

# bats_run <files or dirs> [extra flags]
define bats_run
	@if [ "$(BATS_JOBS)" != 1 ] && [ -z "$(BATS_JOBS_FLAGS)" ]; then \
		echo "make: GNU parallel not found, running bats serially (apt install parallel; BATS_JOBS=1 silences this)"; fi
	$(BATS) $(BATS_FLAGS) $(BATS_JOBS_FLAGS) $(2) $(1)
endef

# --- Go ---
GO ?= /usr/local/go/bin/go
GOFMT ?= $(dir $(GO))gofmt
# golangci-lint is pinned; 'make lint' never installs it (see lint-go).
GOLANGCI_LINT_VERSION := v2.14.0
GOLANGCI_LINT ?= $(firstword $(shell command -v golangci-lint 2> /dev/null) \
	$(wildcard $(HOME)/go/bin/golangci-lint $(HOME)/.local/bin/golangci-lint) golangci-lint)
GOLANGCI_LINT_INSTALL := GOBIN=$$HOME/.local/bin $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
# The Go build cache: the toolchain's default, unless that directory is not
# writable for the caller (a 'sudo go build' with the caller's HOME leaves it
# root-owned), then one of tacctl's own.
ifeq ($(origin GOCACHE),undefined)
GO_DEFAULT_CACHE := $(shell $(GO) env GOCACHE 2> /dev/null)
ifneq ($(GO_DEFAULT_CACHE),)
ifneq ($(shell mkdir -p "$(GO_DEFAULT_CACHE)" 2> /dev/null; [ -w "$(GO_DEFAULT_CACHE)" ] && echo ok),ok)
export GOCACHE := $(HOME)/.cache/tacctl/go-build
endif
endif
endif

# Default: the Go tests, then the bats suite against dist/tacctl.
test: test-go test-bats

# The bats suite (integration, then e2e) against the binary 'make build'
# writes.
test-bats: build
	$(call bats_run,tests/integration tests/e2e)

test-integration: build
	$(call bats_run,tests/integration)

test-e2e: build
	$(call bats_run,tests/e2e)

# Go unit tests (-race needs cgo). Two tests read the 0.2.2 tag (the rollback
# of internal/cli builds it; internal/conf compares its schema): where the tag
# is not in the clone they skip and say so, so CI must fetch the tags
# (git fetch --tags, or a checkout with fetch-depth 0), or they never run.
test-go:
	CGO_ENABLED=1 $(GO) test -race ./...
	CGO_ENABLED=1 $(GO) test -race -tags testknobs ./...

# The Go tests of ./internal/... (or PKGS) as one tracked run that ends with a
# single GATE-GO PASS|FAIL line (tests/tools/gate-go.sh); LOG names the log,
# TAGS the build tags: make gate-go TAGS=testknobs
gate-go:
	GO=$(GO) tests/tools/gate-go.sh $(if $(LOG),-o $(LOG)) $(if $(TAGS),--tags $(TAGS)) $(PKGS)

# What CI runs (.github/workflows/test.yml): every package but internal/cli
# with -race, internal/cli in its two shards, each for both tag sets, as one
# tracked run that ends with a single GATE-CI PASS|FAIL line that names the
# failing tests (tests/tools/gate-ci.sh); LOG names the log. It starts with the
# lint job of CI (make lint). gate-go does not run the race detector or the
# test knobs, so run this before a pull request.
gate-ci:
	GO=$(GO) tests/tools/gate-ci.sh $(if $(LOG),-o $(LOG))

# The whole bats suite (tests/integration/*.bats) against a fresh dist/tacctl,
# as one tracked run that ends with a single BATS-ALL PASS|FAIL line
# (tests/tools/bats-all.sh); LOG names the log, BATS_FILES (a space-separated
# list) the files to run instead of all of them, BATS_JOBS the parallel jobs.
# Run it as an ordinary user, neither root nor one inside a sudo session.
# The recipe refuses root before it builds: the script's own check runs after
# the build, and a root build leaves a root-owned dist/ and build cache behind.
bats-all:
	@[ "$$(id -u)" -ne 0 ] || { echo "make: bats-all: refusing to run as root: run it as an ordinary user (tests/README.md)" >&2; exit 2; }
	$(MAKE) build
	tests/tools/bats-all.sh $(if $(LOG),-o $(LOG))

# internal/yamlpy's PyYAML corpus (docs/plans/go-rewrite.md 3.3): regenerate
# the expected files with PyYAML and compare with the committed ones. Without
# python3 or python3-yaml it says so and passes.
test-pyyaml:
	@if command -v python3 > /dev/null 2>&1; then python3 tests/tools/pyyaml-corpus.py --check && \
		python3 tests/tools/pyyaml-corpus.py --check internal/conf/testdata/pyyaml; \
	else echo "make: python3 not found; the PyYAML corpus was not checked"; fi

# The differential runner (docs/plans/go-rewrite.md 2.5): make test-diff CORPUS=users
test-diff: build
	@[ -x tests/diff/run.sh ] || { echo "make: tests/diff/run.sh does not exist yet"; exit 1; }
	tests/diff/run.sh $(CORPUS)

# dist/tacctl for the harness: the deploy recipe (bin/tacctl.sh --build) with
# the test knobs compiled in.
build:
	bin/tacctl.sh --build dist/tacctl --tags testknobs

# --- release assets (docs/releasing.md) ---------------------------------------
# release-assets: the release binaries of the tag HEAD is at, built with the
# deploy recipe for each architecture (test knobs off), and their SHA256SUMS,
# in dist/release/. A tree with local changes or not at a release tag is
# refused, and so is one whose release metadata is not in place
# (tests/tools/release-preflight.sh); RELEASE_TAG=<name> builds trial assets
# from any tree, without the metadata check.
# release-verify: the user's check before uploading: SHA256SUMS.sig verifies
# with ALLOWED_SIGNERS, every file matches SHA256SUMS, the binary for this
# machine was built from HEAD, and both binaries have the test knobs off and
# HEAD's commit stamped (tests/tools/release-stamps.sh).
# release-reproduce: after the upload, TAG=<tag> from a clean checkout of the
# tag: the published SHA256SUMS is signed and a rebuild gives the same sums
# (tests/tools/release-reproduce.sh, which the release-reproducible workflow
# runs too).
RELEASE_DIR := dist/release
RELEASE_ARCHES := amd64 arm64
ALLOWED_SIGNERS ?= release/allowed_signers

release-assets:
	@tag="$(RELEASE_TAG)"; \
	if [ -z "$$tag" ]; then \
		tag=$$(git describe --tags --exact-match --match '[0-9]*' HEAD 2> /dev/null) \
			|| { echo "make: HEAD is not at a release tag (RELEASE_TAG=<name> builds trial assets)"; exit 1; }; \
		[ -z "$$(git status --porcelain)" ] \
			|| { echo "make: the tree has local changes; release assets are built from a clean checkout of the tag"; exit 1; }; \
		tests/tools/release-preflight.sh "$$tag" || exit 1; \
	fi; \
	rm -rf $(RELEASE_DIR) && mkdir -p $(RELEASE_DIR) || exit 1; \
	for arch in $(RELEASE_ARCHES); do \
		echo "bin/tacctl.sh --build $(RELEASE_DIR)/tacctl-$$tag-linux-$$arch --goarch $$arch"; \
		bin/tacctl.sh --build $(RELEASE_DIR)/tacctl-$$tag-linux-$$arch --goarch $$arch || exit 1; \
	done; \
	cd $(RELEASE_DIR) && sha256sum tacctl-$$tag-linux-* > SHA256SUMS && echo "$(RELEASE_DIR)/SHA256SUMS:" && cat SHA256SUMS

release-verify:
	bin/tacctl.sh --verify-release $(RELEASE_DIR) $(ALLOWED_SIGNERS)
	GO=$(GO) tests/tools/release-stamps.sh $(RELEASE_DIR) "$$(git rev-parse HEAD)"

release-reproduce:
	@[ -n "$(TAG)" ] || { echo "make: release-reproduce needs TAG=<release tag> (from a clean checkout of it)"; exit 1; }
	GO=$(GO) tests/tools/release-reproduce.sh "$(TAG)"

# Statement coverage of the Go tests (with the test knobs, which the bats
# suite's binary has too): coverage/go.out, a per-function summary and
# coverage/index.html.
coverage:
	mkdir -p coverage
	PATH="$(dir $(GO)):$$PATH" CGO_ENABLED=1 $(GO) test -tags testknobs -coverprofile=coverage/go.out ./...
	$(GO) tool cover -func=coverage/go.out | tail -1
	$(GO) tool cover -html=coverage/go.out -o coverage/index.html
	@echo "Report: coverage/index.html"

# Static analysis: the shell that remains (the bootstrap shim, the Linux
# client scripts, the test helpers and tools), then all Go, then the manual
# page (complete and current against the code, and clean under groff), then
# no private names (the repo is public; see tests/tools/no-private.sh), then
# no read of the process's temporary directory (tests/tools/no-os-tempdir.sh),
# no logger started outside internal/audit (tests/tools/no-logger.sh), no
# one-letter spelling of --yes (tests/tools/no-short-yes.sh), no test that
# names the processes or the temporary paths of the whole machine
# (tests/tools/no-shared-proc.sh).
lint: lint-sh lint-go lint-man lint-private lint-tempdir lint-logger lint-short-yes lint-shared-proc lint-docs

# man/tacctl.1 against the code (docs/plans/0.2.3-plan.md D57): the Man tests
# of internal/cli (every command, flag, configuration key, path, environment
# variable, exit status and tier row is in the page; the generated blocks are
# current), then the page under groff with all warnings on, which must print
# nothing. No terminal is needed. A stale page: run 'make man'.
# MAN_TESTS selects the tests named TestMan<Word> (not the TestManaged* ones,
# which are about managed servers) and the TestPty*Man ones.
MAN_TESTS ?= ^(TestMan([^a]|a[^g]|$$)|TestPty.*Man$$)
lint-man:
	LANG=C.UTF-8 $(GO) test -count=1 ./internal/cli -run '$(MAN_TESTS)'
	@command -v groff > /dev/null 2>&1 || { echo "make: groff not found (apt install groff); it checks man/tacctl.1"; exit 1; }
	@out=$$(groff -k -ww -man -Tutf8 man/tacctl.1 2>&1 > /dev/null); if [ -n "$$out" ]; then \
		echo "groff -k -ww -man man/tacctl.1:"; echo "$$out"; exit 1; fi

# Rewrite the generated blocks of man/tacctl.1 (the TIERS table, the
# configuration keys, each command's tier line and flag list) from the code;
# a command's block is added at the end of its first entry when it has none.
# The prose around the blocks is hand-written. Commit the page.
man:
	LANG=C.UTF-8 $(GO) test -count=1 ./internal/cli -run TestManGeneratedBlocksAreCurrent -update-man

lint-private:
	tests/tools/no-private.sh

# The temporary directory of an invocation is paths.Paths.TempDir.
lint-tempdir:
	tests/tools/no-os-tempdir.sh

# Every audit line is written by internal/audit (App.Audit).
lint-logger:
	tests/tools/no-logger.sh

# --yes has no one-letter spelling (tests/tools/no-short-yes.sh).
lint-short-yes:
	tests/tools/no-short-yes.sh

# A test does not match the processes of the whole machine (pgrep -f, pkill -f,
# killall) or use /tmp or /dev/shm itself (tests/tools/no-shared-proc.sh).
lint-shared-proc:
	tests/tools/no-shared-proc.sh

# No line of a fenced code block of the user documentation is wider than
# GitHub shows (tests/tools/doc-width.sh).
lint-docs:
	tests/tools/doc-width.sh

# Run the same check on every push (local hook; not versioned by git).
hooks:
	ln -sf ../../tests/tools/pre-push .git/hooks/pre-push

lint-sh:
	$(SHELLCHECK) bin/tacctl.sh config/linux/*.sh
	$(SHELLCHECK) tests/helpers/*.bash tests/tools/*.sh tests/tools/pre-push tests/diff/*.sh tests/diff/stubs/*/*
	$(SHELLCHECK) tests/containers/*.sh tests/containers/*/*.sh

lint-go:
	@git rev-parse -q --verify '0.2.2^{commit}' > /dev/null 2>&1 || echo "make: note: the 0.2.2 tag is not in this clone, so two Go tests skip (the rollback build, the 0.2.2 schema). CI must fetch the tags: git fetch --tags"
	@out=$$($(GOFMT) -l cmd internal); if [ -n "$$out" ]; then echo "gofmt -l: not formatted:"; echo "$$out"; exit 1; fi
	$(GO) vet ./...
	$(GO) vet -tags testknobs ./...
	@if ! command -v $(GOLANGCI_LINT) > /dev/null 2>&1; then \
		echo "make: golangci-lint $(GOLANGCI_LINT_VERSION) not found. Install it for your user (no root):"; \
		echo "    $(GOLANGCI_LINT_INSTALL)"; exit 1; fi
	@v=$$($(GOLANGCI_LINT) version --short 2> /dev/null); if [ "v$${v#v}" != "$(GOLANGCI_LINT_VERSION)" ]; then \
		echo "make: $(GOLANGCI_LINT) is version '$$v'; this tree pins $(GOLANGCI_LINT_VERSION):"; \
		echo "    $(GOLANGCI_LINT_INSTALL)"; exit 1; fi
	PATH="$(dir $(GO)):$$PATH" $(GOLANGCI_LINT) run ./...
	PATH="$(dir $(GO)):$$PATH" $(GOLANGCI_LINT) run --build-tags testknobs ./...

# First-time setup: ensure bats submodules are populated.
bootstrap:
	git submodule update --init --recursive

# What this checkout and machine lack for the targets above: one line per tool
# or file, ok, missing (with the fix) or expected (optional), and exit 1 when
# any is missing. It only looks: no install, no test, no network, no sudo
# (tests/tools/doctor.sh).
doctor:
	GO="$(GO)" GOFMT="$(GOFMT)" GOLANGCI_LINT="$(GOLANGCI_LINT)" tests/tools/doctor.sh

clean:
	rm -rf coverage dist
