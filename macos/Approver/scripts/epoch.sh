#!/bin/bash
# The one source of the helper's security epoch (review 1 I-3 and review 3
# I7): the number is read from ApproverCore's Ledger.swift, so a bump there
# moves the entitlement templates with it instead of leaving a script at
# epoch 1 while the helper uses another. build-app.sh and check-bundle.sh
# source this file; check-bundle-test.sh checks its groups against the rules
# for epochs 1, 2 and 3. The Team ID arrives as an argument and is never
# printed here.
set -euo pipefail

# approver_epoch prints the security epoch: the `public let securityEpoch`
# line of the Ledger copy named by APPROVER_LEDGER (the package's own
# Ledger.swift by default, found next to this file).
approver_epoch() {
	local ledger=${APPROVER_LEDGER:-"$(cd "$(dirname "${BASH_SOURCE[0]}")/../Sources/ApproverCore" && pwd)/Ledger.swift"}
	local number
	number=$(sed -n 's/^public let securityEpoch = \([0-9][0-9]*\)$/\1/p' "$ledger" | head -n 1)
	[ -n "$number" ] || { echo "epoch.sh: no public let securityEpoch line in $ledger" >&2; return 1; }
	printf '%s\n' "$number"
}

# approver_epoch_groups <teamID> prints the keychain access groups the
# entitlement lists for that team (ruling B9): only e1 at epoch 1, eN and
# eN-1 from epoch 2 — never more, so an older helper cannot reach two epochs
# back.
approver_epoch_groups() {
	[ "$#" -eq 1 ] || { echo "epoch.sh: approver_epoch_groups needs exactly the team identifier" >&2; return 64; }
	local team=$1 e i
	e=$(approver_epoch)
	i=$e
	while [ "$i" -ge 1 ] && [ "$i" -ge $((e - 1)) ]; do
		printf '%s.dev.shadow.tailkeeper.approver.e%s\n' "$team" "$i"
		i=$((i - 1))
	done
}
