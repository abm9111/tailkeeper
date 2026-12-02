# tailkeeper: rules for agents

tailkeeper is a read-only Tailscale CLI and stdio MCP server in Go. Read `docs/design.md` and `docs/threat-model.md`. A `*.local.md` file holds one machine's private notes: it is never committed, and agents keep it out of their context.

## The gate

- `make verify` passes before and after every change, and before every commit. It runs gofmt, vet (including a Windows build), staticcheck, golangci-lint (gosec, errcheck, errorlint, bodyclose, misspell, ineffassign, unused), race tests (with the growth guard on the masking paths), the generated-docs and dependency checks, govulncheck and `go mod verify`. CI runs the same target, then `make actionlint` (the workflow files and, with shellcheck, `scripts/` and `macos/Approver/scripts/`) and `make cover` (statement coverage including the end-to-end runs; it fails below 90%, and below 95% for `internal/acl` and `internal/guard` measured from their own tests).
- On macOS, run the helper's XCTest suite, its lint ratchet and the ad-hoc bundle check as part of the gate: `make swift-test`, `make swift-lint` and `make approver-app-check` pass beside `make verify` (other systems skip them, so `make verify` stays portable).
- `docs/tools.md`, `docs/scopes.md`, `docs/dependencies.md` and `THIRD_PARTY_LICENSES` are generated. After changing a tool, run `make docs`; after changing dependencies, review the diff of `make deps`; commit the results.
- Commit messages are `type: description`. Stage files by name, never `git add <directory>`.
- Never `--no-verify`. If a hook blocks, report what it says and stop.
- Agents do not push, tag or sign. The owner signs every commit and tag and pushes.

## Credentials and identifiers

- Never put a credential in an argument, a file in this repository, a test or a log.
- Never copy a tailnet ID, OAuth client IDs, device addresses or internal hostnames into chat, commits, docs or tests. `tailkeeper doctor` shows only the first four characters of the tailnet and OAuth client IDs, and `tailkeeper audit tail` those of the tailnet ID unless the configuration sets `"personalData": "show"`; the log file itself holds the whole ID, so read it through `audit tail`.
- Never read, print or copy the privacy key (TAILKEEPER_PRIVACY_KEY); tests build keys with strings.Repeat.
- Tests use the fake API in `internal/api/apitest`; never point a test at the real API.
- tailkeeper only reads. Apart from the credential's token request, its only API request other than GET is `POST .../acl/validate`: `acl_test`, `acl_validate` and `doctor --probe` send a test, the live policy, a proposed policy or a synthetic document to Tailscale for validation, which changes nothing, and send nothing else; the API client refuses any other, and the fake API fails any test in which one gets past that guard. Policy and settings changes are the owner's, made in the admin console. Write tools arrive in M2, behind an approval gate.

## The installed binary

- MCP hosts should run the binary `make install` writes (`~/.local/bin/tailkeeper` by default). Only `make install` writes it, and only from a clean tree that passes the gate. `make build` writes `bin/`, which nothing live uses.
- The macOS helper's signed build is the owner's, never an agent's: `make approver-app` (without `--adhoc`), `macos/Approver/scripts/build-app.sh` without `--adhoc` and `macos/Approver/scripts/notarize.sh` use the Developer ID certificate, the provisioning profile and the notary credential — agents never run them. The ad-hoc checks (`make approver-app-check`, `check-bundle-test.sh`) are agent-safe and are what CI runs.
- After `make install`, test the MCP server end to end with the host-supported client. Confirm the call in `tailkeeper audit tail -n 5` and run `tailkeeper audit verify`. The existing Claude-specific invocation is retained in `CLAUDE.md`.
