# `make verify` is the gate every change passes before it is committed.
GO          ?= go
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS     := -s -w -X github.com/abm9111/tailkeeper/internal/version.Version=$(VERSION)
STATICCHECK := honnef.co/go/tools/cmd/staticcheck@v0.8.2
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.8.0
GOLANGCI    := github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0
ACTIONLINT  := github.com/rhysd/actionlint/cmd/actionlint@v1.7.12
GORELEASER  := github.com/goreleaser/goreleaser/v2@v2.18.2
BINDIR      ?= $(HOME)/.local/bin
TEST_TIMEOUT ?= 300s

.PHONY: build install test swift-test swift-lint approver-app approver-app-check cover cover-pkg bench fuzz mutate live probe-acl vet fmt-check lint lint-extra actionlint vuln docs docs-check deps deps-check release-notes-check release-check verify

# Every go command a recipe runs refuses to change go.mod or go.sum, whatever GOFLAGS the
# environment or the command line carries (a stray -mod=mod) and even if a vendor/
# directory appears and switches the default to -mod=vendor (spec §20). The flag is
# appended, not assigned: a developer's own GOFLAGS (such as -count=1) is kept, and Go
# honours the last -mod, so `make GOFLAGS=-mod=mod build` still ends in readonly. Copies
# of -mod=readonly are removed first: the exported value comes back through the
# environment into every nested $(MAKE) (install runs `$(MAKE) verify`), and each level
# would otherwise add one more.
# `override` is what lets the makefile edit a value given on the command line. Flags a
# command does not know are ignored, so `go mod verify` and the tools run as
# `go run module@version` are unaffected. scripts/deps.sh does the same when it is run
# directly.
override GOFLAGS := $(strip $(filter-out -mod=readonly,$(GOFLAGS)) -mod=readonly)
export GOFLAGS

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/tailkeeper ./cmd/tailkeeper

# The binary MCP hosts and your PATH run. `make build` only rewrites bin/ on whatever
# branch is checked out. install passes the gate, refuses uncommitted changes before and
# after the build (fails closed outside a repository) and a commit made while the gate
# ran, checks that the binary runs and names HEAD (a VERSION override or a cross-compile
# fails here), then swaps the file in one rename so a running server is untouched.
CLEAN := out="$$(git status --porcelain)" || exit 1; test -z "$$out" || { echo "install: commit, stash or remove these first:"; echo "$$out"; exit 1; }
HEAD0 := $(shell git rev-parse --verify -q HEAD 2>/dev/null)

install:
	@$(CLEAN)
	$(MAKE) verify
	$(MAKE) build
	@$(CLEAN)
	@test -n "$(HEAD0)" && test "$$(git rev-parse --verify -q HEAD)" = "$(HEAD0)" || { echo "install: no commit, or HEAD moved while the gate ran"; exit 1; }
	@test "$$(bin/tailkeeper version)" = "tailkeeper $$(git describe --tags --always)" || { echo "install: bin/tailkeeper does not name HEAD"; exit 1; }
	mkdir -p $(BINDIR)
	install -m 0755 bin/tailkeeper $(BINDIR)/.tailkeeper.new
	$(BINDIR)/.tailkeeper.new version
	mv -f $(BINDIR)/.tailkeeper.new $(BINDIR)/tailkeeper
	$(BINDIR)/tailkeeper version

# The go test lines below drop TAILKEEPER_LIVE: an ambient TAILKEEPER_LIVE=1 in the
# shell must never send the gate to the tailnet your configuration names. Only the
# live target sets it, and only for its own test run.
#
# The package timeout is an aggregate hang guard, not a performance target. CI supplies
# a larger budget for busy runners; individual performance guards keep their own deadlines.
# TestTheGuardDeadlinesAreUnderTheirTimeouts checks these bindings and recipes.
test:
	env -u TAILKEEPER_LIVE $(GO) test -race -count=1 -timeout "$(TEST_TIMEOUT)" ./...

# The Swift tests of the macOS approver helper. SWIFT_TEST_FLAGS adds flags to
# swift test, for example --disable-sandbox on a host that forbids sandbox-exec;
# it is empty by default, so SwiftPM keeps its build sandbox. Other hosts skip,
# so `make verify` stays portable. Every XCTest bundle that starts must also
# print its matching passed line (re-check G, item 3), so a process exit
# mid-bundle cannot read as green. APPROVER_REQUIRE_WINDOW=1 (CI pins it) adds
# the window-session contract (final F2, I-3): window tests skip when
# the runner has no display, and a green run that skipped them proves nothing,
# so the target greps the XCTest output for skipped tests and fails above
# zero instead of letting CI read a pass that never opened a window.
SWIFT_TEST_FLAGS ?=
APPROVER_REQUIRE_WINDOW ?=
swift-test:
ifeq ($(shell uname -s),Darwin)
	@log=$$(mktemp) || exit 1; trap 'rm -f "$$log"' EXIT INT TERM; \
	swift test --package-path macos/Approver $(SWIFT_TEST_FLAGS) >"$$log" 2>&1; status=$$?; cat "$$log"; \
	[ "$$status" -eq 0 ] || exit "$$status"; \
	awk -F"'" 'NF == 3 && $$1 == "Test Suite " && $$2 ~ /\.xctest$$/ { \
		if ($$3 ~ /^ started at /) { open[$$2]++; total++ } \
		else if ($$3 ~ /^ passed at / && open[$$2] > 0) { open[$$2]-- } } \
		END { if (total == 0) { print "swift-test: no XCTest bundle ran"; exit 1 } \
			for (b in open) if (open[b] != 0) { print "swift-test: " b " started without a matching passed line"; exit 1 } }' "$$log" || exit 1; \
	if [ "$(APPROVER_REQUIRE_WINDOW)" = "1" ]; then \
		skipped=$$(grep "' skipped" "$$log" | wc -l | tr -d ' '); \
		[ "$$skipped" -eq 0 ] || { echo "swift-test: $$skipped test(s) skipped and APPROVER_REQUIRE_WINDOW=1: the window behaviours went untested"; exit 1; }; \
	fi
else
	@echo "swift-test: skipped (macOS only)"
endif

# The helper's lint ratchet (ruling B10): force casts, tries and unwraps are
# refused, and the complexity and length limits are the worst values Sources/
# held when the ratchet was measured, so nothing can grow past them. --strict
# makes a warning fail too, and a swiftlint:disable comment in Sources fails
# the target: a rule a comment disables is a rule the ratchet no longer
# measures (review 3, M2). It runs from the package so it finds its own
# configuration and the tests' narrower one. Other hosts skip, so
# `make verify` stays portable.
swift-lint:
ifeq ($(shell uname -s),Darwin)
	cd macos/Approver && swiftlint lint --strict
	@if grep -rn "swiftlint:disable" macos/Approver/Sources; then \
		echo "swift-lint: a swiftlint:disable comment disables a ratchet rule; remove it"; \
		exit 1; \
	fi
else
	@echo "swift-lint: skipped (macOS only)"
endif

# The owner's signed bundle (ruling B11). build-app.sh reads the Team ID from
# the provisioning profile named by APPROVER_PROFILE and never prints it; the
# certificate, the profile and the notary keychain profile stay outside the
# repository, and the bundle lands in macos/Approver/build/release. The
# release check runs on the owner's bundle before it can be notarised
# (review 3, I1). Other hosts skip.
approver-app:
ifeq ($(shell uname -s),Darwin)
	bash macos/Approver/scripts/build-app.sh
	bash macos/Approver/scripts/check-bundle.sh --release "macos/Approver/build/release/tailkeeper Approver.app"
else
	@echo "approver-app: skipped (macOS only)"
endif

# The bundle checks CI runs (rulings B10 and B11, review 3 I1 and I2): build
# the ad-hoc bundle and check it, build the acceptance variant, then run
# check-bundle-test.sh over both — the acceptance refusal is a control there
# now (final F3, I-2), and the target requires the script's own "every
# control behaved" line, so an early exit inside it cannot read as a pass.
# SWIFT_BUILD_FLAGS adds flags to the script's swift build the way
# SWIFT_TEST_FLAGS does for swift test; it is empty by default, so CI runs
# the build as written.
SWIFT_BUILD_FLAGS ?=
approver-app-check:
ifeq ($(shell uname -s),Darwin)
	bash macos/Approver/scripts/build-app.sh --adhoc
	bash macos/Approver/scripts/check-bundle.sh --adhoc "macos/Approver/build/adhoc/tailkeeper Approver.app"
	bash macos/Approver/scripts/build-app.sh --adhoc --acceptance
	@out=$$(bash macos/Approver/scripts/check-bundle-test.sh "macos/Approver/build/adhoc/tailkeeper Approver.app" "macos/Approver/build/acceptance/tailkeeper Approver.app" 2>&1) || { printf '%s\n' "$$out"; exit 1; }; \
	printf '%s\n' "$$out" | grep -q "every control behaved" || { echo "approver-app-check: check-bundle-test.sh never reached its final line"; exit 1; }
else
	@echo "approver-app-check: skipped (macOS only)"
endif

# Statement coverage of every package by every test, the end-to-end runs of the
# built binary included (cmd/tailkeeper builds it with -cover when go test collects
# coverage). Each code block counts once, however many binaries ran it; the floor
# compares exact counts, not a rounded percentage. Fails below COVER_MIN percent.
COVER_MIN ?= 90

cover: cover-pkg
	@root="$$(mktemp -d)" && trap 'rm -rf "$$root"' EXIT && mkdir "$$root/data" && \
	env -u TAILKEEPER_LIVE $(GO) test -count=1 -timeout "$(TEST_TIMEOUT)" -cover -coverpkg=github.com/abm9111/tailkeeper/... ./... -args -test.gocoverdir="$$root/data" && \
	$(GO) tool covdata textfmt -i="$$root/data" -o="$$root/cover.out" && \
	awk -v m="$(COVER_MIN)" 'BEGIN { if (m !~ /^[0-9]+([.][0-9]+)?$$/) { print "COVER_MIN must be a number, not \"" m "\""; bad = 1; exit 2 } } \
		NR > 1 { stmts[$$1] = $$2; if ($$3 > 0) hit[$$1] = 1 } \
		END { if (bad) exit 2; for (b in stmts) { n += stmts[b]; if (b in hit) c += stmts[b] } if (n == 0) exit 1; \
			printf "coverage: %.2f%% of %d statements (minimum %s%%)\n", 100 * c / n, n, m; exit !(100 * c >= m * n) }' "$$root/cover.out"

# The packages whose own tests must cover COVER_PKG_MIN percent of their statements: the
# engine and its guard, the security catalogues, and the write path (executor, signer, plan
# and gate), which the end-to-end runs reach only in part and whose gaps the aggregate
# figure above would hide. Each package is measured on its own, with only its own tests.
# Fails closed: a package with no statements in its profile, or whose tests fail, fails
# the target.
COVER_PKGS    ?= ./internal/acl ./internal/guard ./internal/securitypack ./internal/releasebundle ./internal/executor ./internal/signer ./internal/plan ./internal/gate ./internal/approver ./internal/approval
COVER_PKG_MIN ?= 95

cover-pkg:
	@set -eu; \
	printf '%s\n' "$(COVER_PKG_MIN)" | grep -Eq '^[0-9]+([.][0-9]+)?$$' || { echo "cover-pkg: COVER_PKG_MIN must be a number, not \"$(COVER_PKG_MIN)\""; exit 2; }; \
	[ -n "$(strip $(COVER_PKGS))" ] || { echo "cover-pkg: COVER_PKGS names no package"; exit 2; }; \
	root="$$(mktemp -d)"; trap 'rm -rf "$$root"' EXIT; \
	for pkg in $(COVER_PKGS); do \
		env -u TAILKEEPER_LIVE $(GO) test -count=1 -timeout "$(TEST_TIMEOUT)" -coverprofile="$$root/cover.out" "$$pkg" || { echo "cover-pkg: the tests of $$pkg failed"; exit 1; }; \
		awk -v m="$(COVER_PKG_MIN)" -v p="$$pkg" 'NR > 1 { n += $$2; if ($$3 > 0) c += $$2 } \
			END { if (n == 0) { print "cover-pkg: " p " has no statements in its profile"; exit 1 } \
				printf "coverage of %s from its own tests: %.2f%% of %d statements (minimum %s%%)\n", p, 100 * c / n, n, m; exit !(100 * c >= m * n) }' "$$root/cover.out" || exit 1; \
	done

# Benchmarks of the masking paths and two end-to-end tools, six runs each so
# benchstat (golang.org/x/perf/cmd/benchstat) can compare two saved outputs. Not
# part of verify: timings vary by machine. TestMaskingScalesLinearly, which
# verify runs, is the regression gate.
bench:
	$(GO) test -run '^$$' -bench . -benchmem -count 6 ./internal/sanitize ./internal/privacy ./internal/tools

# Runs every fuzz target for FUZZTIME each (go test -fuzz takes one at a time). A failing
# input is written to testdata/fuzz/<target>/ and fails the run. Fails closed: each
# package's listing is captured on its own, so a listing that fails (a compile error)
# fails the run instead of reading as "no targets", and the run fails unless it ran at
# least FUZZ_MIN targets (twenty exist today). A package with no fuzz target is fine. Not
# part of verify: it takes minutes and its inputs are random.
#
# FUZZ_PKG limits the run to some packages (go list patterns, such as ./internal/acl); the
# nightly workflow runs one package for each of its jobs and sets FUZZ_MIN to the number
# of targets that package holds.
FUZZTIME ?= 20s
FUZZ_MIN ?= 20
FUZZ_PKG ?= ./...

fuzz:
	@set -eu; \
	case "$(FUZZ_MIN)" in ''|*[!0-9]*) echo "fuzz: FUZZ_MIN must be a whole number, not \"$(FUZZ_MIN)\""; exit 2;; esac; \
	pkgs="$$($(GO) list $(FUZZ_PKG))" || { echo "fuzz: go list $(FUZZ_PKG) failed"; exit 1; }; \
	n=0; \
	for pkg in $$pkgs; do \
		listing="$$($(GO) test -list '^Fuzz' $$pkg)" || { echo "fuzz: go test -list failed for $$pkg"; exit 1; }; \
		names="$$(printf '%s\n' "$$listing" | awk '/^Fuzz/')" || { echo "fuzz: could not read the listing for $$pkg"; exit 1; }; \
		for f in $$names; do \
			echo "fuzz $$pkg $$f"; \
			$(GO) test -run '^$$' -fuzz "^$$f$$" -fuzztime "$(FUZZTIME)" $$pkg; \
			n=$$((n + 1)); \
		done; \
	done; \
	echo "fuzz: ran $$n target(s) (minimum $(FUZZ_MIN))"; \
	if [ "$$n" -lt "$(FUZZ_MIN)" ]; then echo "fuzz: fewer than $(FUZZ_MIN) targets ran, so the listing or the package list is wrong"; exit 1; fi

# Checks that the tests of a package notice a change to its code: for each mutant listed in
# the package's mutants.txt (a change, and the tests one of which must fail with it) it
# builds and tests a copy of the repository, and fails if a mutant survives. MUTATE_PKG
# limits it to one package directory (make mutate MUTATE_PKG=internal/acl); without it
# every package with a mutants.txt runs. Not part of verify: each mutant builds and tests
# a package. The result for a pull request's packages goes in its description.
MUTATE_PKG ?=

mutate:
	$(GO) run scripts/mutate.go $(MUTATE_PKG)

# Runs every tool once against the tailnet your configuration names, and one MCP
# session, through the built binary, and checks the results without printing them:
# only tool names, outcomes, error codes, sizes and counts reach the terminal. Uses
# your real configuration and credential: never run in CI, and not part of verify.
# The tests stay inert without TAILKEEPER_LIVE=1, which only this target sets.
#
# LIVE_UNAVAILABLE: list the tools your credential or plan does not cover, as a comma
# list of tool names (make live LIVE_UNAVAILABLE=network_flow_logs,oauth_apps_list,oauth_app_get).
# A tool that answers with a scope, plan or payment error, or with not_found (Tailscale
# answers 404 to some documented paths a plan does not have), counts as unavailable only
# if it is listed here; any other tool that does is a failure, so a credential with no
# usable scope cannot pass, and a wrong path still fails. doctor --probe's read probe of a
# tool that came out unavailable may warn, which is a note; a listed tool that failed another
# way is not excused, and the canary test and policy probes must still read ok.
# The test logs the list when it starts.
#
# scripts/live-check.sh fails the run if a live test skipped (it checked nothing) or
# did not reach its closing line, and prints only the lines that hold no tailnet value.
#
# The go test timeout is 1500s. Each of the 58 calls may take up to 90s (live_test.go),
# so a run in which most calls time out needs longer; a run that runs out of time ends
# without a pass line, which fails, and the log is withheld. 55 is the most processes a
# run starts: one for each tool; the calls made on their answers (the version pair's diff,
# the pseudonym test, an empty patch and a baseline patch); doctor --probe; and two that
# happen only when they apply: the GitOps oracle's diff (the policy is managed outside the
# admin console and TAILKEEPER_LIVE_POLICY_SOURCE names a file) and the second spelling of
# the baseline patch (the server refused the first as invalid).
#
# TestLivePolicy, the third live test, builds the probe-tagged binary and runs its
# self-check: counts from the live policy, and the shapes of probes A-1, A-8, A-9,
# A-10 and H-1 against the committed captures. A release build has neither the tag
# nor that command. The call count above is the tool rows and doctor, not this check:
# its thirty or so requests, two seconds apart, share the 1500s timeout.
LIVE_UNAVAILABLE ?=

live: export TAILKEEPER_LIVE_UNAVAILABLE := $(LIVE_UNAVAILABLE)
live:
	@log="$$(mktemp)" || exit 1; trap 'rm -f "$$log"' EXIT; \
	TAILKEEPER_LIVE=1 $(GO) test -count=1 -timeout 1500s -run '^TestLive' -v ./cmd/tailkeeper > "$$log" 2>&1; status=$$?; \
	./scripts/live-check.sh "$$log" "$$status"

# The live probes of the validate endpoint: about 50 POSTs to .../acl/validate, each a
# synthetic document or one built in memory from the tailnet's own policy and sent back to
# its own validate endpoint, which changes nothing, and up to ten reads (the policy and the
# configuration audit log, which needs the logs:configuration:read scope), one request
# every 2 s, through the read client and your real configuration and credential. Owner-run
# only, like make live: the target is never run in CI (a test in cmd/tailkeeper builds the
# tagged binary only to prove that it stops without a configuration and sends nothing), it is
# not part of verify, and the command is never in a release, because it exists only in a
# binary built with -tags probe, which this target builds into a temporary directory and removes. It prints statuses, key paths, error texts reduced to
# templates, counts and booleans, never a value from the tailnet, and writes one skeleton
# file per probe into PROBE_OUT, for you to read, scan with both secret scanners, and commit.
# PROBE_ARGS passes more flags on, such as --only A-9 to run one probe again.
PROBE_OUT ?= internal/api/apitest/testdata/observed
PROBE_ARGS ?=

probe-acl:
	@dir="$$(mktemp -d)" || exit 1; trap 'rm -rf "$$dir"' EXIT INT TERM; \
	CGO_ENABLED=0 $(GO) build -tags probe -trimpath -o "$$dir/tailkeeper-probe" ./cmd/tailkeeper || exit 1; \
	TAILKEEPER_LIVE=1 "$$dir/tailkeeper-probe" probe-acl --out "$(PROBE_OUT)" $(PROBE_ARGS)

# Strict mode, re-exec and log locking have Windows-only files: vet them too.
# scripts/mutate.go and scripts/recipes.go have `//go:build ignore`, so ./... never
# loads them; naming the file makes go vet (and golangci-lint, in lint-extra) read
# each despite the tag.
vet:
	$(GO) vet ./...
	GOOS=windows $(GO) vet ./...
	$(GO) vet scripts/mutate.go
	$(GO) vet scripts/recipes.go
	$(GO) vet scripts/mcpb.go
	GOOS=windows $(GO) vet scripts/mutate.go
	GOOS=windows $(GO) vet scripts/recipes.go
	GOOS=windows $(GO) vet scripts/mcpb.go

fmt-check:
	@out="$$(gofmt -l .)" || exit 1; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

# staticcheck runs under the toolchain pinned in go.mod, like the build and govulncheck.
# (v0.8.1 could not read go1.27.4 export data and ran under go1.27.1; v0.8.2 can.)
lint:
	$(GO) run $(STATICCHECK) ./...

# gosec, errcheck, errorlint, bodyclose, misspell, ineffassign and unused
# (.golangci.yml). staticcheck stays in `lint`.
lint-extra:
	$(GO) run $(GOLANGCI) run ./...
	$(GO) run $(GOLANGCI) run scripts/mutate.go
	$(GO) run $(GOLANGCI) run scripts/recipes.go
	$(GO) run $(GOLANGCI) run scripts/mcpb.go

# Checks the workflow files: syntax, expressions, permissions and the shell in run:
# steps; and, with shellcheck itself, the scripts in scripts/. The fenced yaml, sh and
# bash blocks of docs/recipes (backtick or tilde fences) are extracted into a temporary
# directory and linted the same way, and the directory is removed. A fence the extractor
# cannot read as one (an unknown tag, one inside a blockquote, one indented four spaces)
# fails the target with the file and line. Not part of verify. CI runs this target in
# verify.yml. Run from the repository root: the extractor reads docs/recipes, and
# actionlint with no arguments reads .github/workflows.
#
# actionlint checks the shell in run: steps by calling shellcheck, and without shellcheck
# on PATH it checks none and still exits 0 (a planted SC2086 gave 1 with it, 0 without).
# So the target fails closed without it. CI uses the shellcheck on its runner image
# (ubuntu-24.04); no workflow step installs or pins one. Versions differ (an older one
# reports SC2015 where a newer does not), so a clean local run is not always a clean CI
# run. The target prints the version it judged with, so the log of either run says which.
actionlint:
	@command -v shellcheck >/dev/null || { echo "actionlint needs shellcheck on PATH: without it the shell in the workflow steps and scripts/ is not checked"; exit 1; }
	shellcheck --version
	@tmp="$$(mktemp -d)" || exit 1; trap 'rm -rf "$$tmp"' EXIT INT TERM; \
	$(GO) run scripts/recipes.go -dir "$$tmp" || exit 1; \
	if [ -d "$$tmp/github/workflows" ]; then $(GO) run $(ACTIONLINT) "$$tmp"/github/workflows/*.yml || exit 1; fi; \
	if [ -d "$$tmp/scripts" ]; then shellcheck "$$tmp"/scripts/*.sh || exit 1; fi
	$(GO) run $(ACTIONLINT)
	shellcheck scripts/*.sh
	shellcheck macos/Approver/scripts/*.sh

vuln:
	$(GO) run $(GOVULNCHECK) ./...

docs:
	$(GO) run ./cmd/tailkeeper docs > docs/tools.md
	$(GO) run ./cmd/tailkeeper docs --scopes > docs/scopes.md

docs-check:
	$(GO) run ./cmd/tailkeeper docs --check docs/tools.md
	$(GO) run ./cmd/tailkeeper docs --scopes --check docs/scopes.md

# docs/dependencies.md lists what the binary links, per release target; THIRD_PARTY_LICENSES
# holds the licence text of every module it links, and ships in each release archive
# (scripts/licenses.sh, from the go toolchain and the module cache). Each is written to a
# side file first, so a failing script cannot leave a truncated one.
deps:
	@./scripts/deps.sh > docs/dependencies.md.new && mv docs/dependencies.md.new docs/dependencies.md || { rm -f docs/dependencies.md.new; echo "deps: scripts/deps.sh failed; docs/dependencies.md is unchanged"; exit 1; }
	@./scripts/licenses.sh > THIRD_PARTY_LICENSES.new && mv THIRD_PARTY_LICENSES.new THIRD_PARTY_LICENSES || { rm -f THIRD_PARTY_LICENSES.new; echo "deps: scripts/licenses.sh failed; THIRD_PARTY_LICENSES is unchanged"; exit 1; }

# The binary's dependencies are reviewed: a difference fails, and so does gopkg.in/yaml,
# which only the OpenAPI pin tests may use (spec §20). The generator runs once, into a
# file, so its own failure fails the check; the checks all run, so one failure does
# not hide another. The YAML test reads dependency rows only (the header names yaml.v3
# as test-only), and grep's exit 2 (an error) fails it like a match. THIRD_PARTY_LICENSES
# is checked the same way: a module added, removed or re-versioned, or a licence file
# changed, fails until `make deps` is run and the diff reviewed.
deps-check:
	@out="$$(mktemp)" || exit 1; lic="$$(mktemp)" || exit 1; trap 'rm -f "$$out" "$$lic"' EXIT; \
	./scripts/deps.sh > "$$out" || { echo "deps-check: scripts/deps.sh failed"; exit 1; }; \
	rc=0; \
	diff -u docs/dependencies.md "$$out" || { echo "deps-check: dependencies changed; review them, then run make deps"; rc=1; }; \
	grep -qE '^- `gopkg\.in/yaml[./]' "$$out"; \
	if [ $$? -ne 1 ]; then echo "deps-check: the binary links a YAML parser"; rc=1; fi; \
	./scripts/licenses.sh > "$$lic" || { echo "deps-check: scripts/licenses.sh failed"; exit 1; }; \
	diff -u THIRD_PARTY_LICENSES "$$lic" || { echo "deps-check: THIRD_PARTY_LICENSES is stale; review the change, then run make deps"; rc=1; }; \
	exit $$rc

# What a release does with the notes it is given, before any tag exists. The release job
# passes the notes it cut from CHANGELOG.md with --release-notes, and GoReleaser reads
# that file in its changelog stage; v0.5.0 was published with only the footer because the
# stage was disabled. A snapshot leaves the stage out, so this is a run of the release
# path with nothing published: no --snapshot, no signing, no SBOM, validation off (the
# tree is not at a tag) and publishing skipped. Its debug log goes to
# scripts/release-notes-check.sh, which fails unless the stage ran and read the fixture.
# GoReleaser takes the nearest tag as the version, so what this builds is not for use;
# the snapshot that follows in release-check starts by cleaning dist/.
RELEASE_NOTES_FIXTURE := scripts/testdata/release-notes.md

release-notes-check:
	@log="$$(mktemp)" || exit 1; trap 'rm -f "$$log"' EXIT; \
	$(GO) run $(GORELEASER) --verbose release --clean --skip=publish,sign,sbom,validate,announce --release-notes $(RELEASE_NOTES_FIXTURE) > "$$log" 2>&1 \
		|| { tail -n 40 "$$log"; echo "release-notes-check: GoReleaser failed"; exit 1; }; \
	./scripts/release-notes-check.sh $(RELEASE_NOTES_FIXTURE) "$$log"

# Validates .goreleaser.yaml, runs the release-notes check above, and builds every
# archive into dist/ as a snapshot without publishing, signing or writing SBOMs (cosign
# and syft run only in the release workflow). Not in verify: it builds five targets
# twice and downloads GoReleaser.
release-check:
	$(GO) run $(GORELEASER) check
	$(MAKE) release-notes-check
	$(GO) run $(GORELEASER) release --snapshot --clean --skip=sign,sbom,publish

verify: fmt-check vet lint lint-extra test docs-check deps-check vuln
	$(GO) mod verify
