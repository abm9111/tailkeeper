#!/bin/bash
# The one source of the helper's security epoch (review 1 I-3 and review 3
# I7): the number is read from ApproverCore's Ledger.swift, so a bump there
# moves the entitlement templates with it instead of leaving a script at
# epoch 1 while the helper uses another. build-app.sh and check-bundle.sh
# source this file; check-bundle-test.sh checks its groups against the rules
# for epochs 1, 2 and 3. The Team ID arrives as an argument and is never
# printed here. The Ledger path is an explicit argument too, never an
# environment override (final F3): a build cannot be pointed at a different
# copy by an exported variable.
set -euo pipefail

# approver_epoch [ledger] prints the security epoch: the single `public let
# securityEpoch = N` line (with a positive integer N) of the Ledger named by
# the argument (the package's own Ledger.swift by default, found next to this
# file).
approver_epoch() {
	local ledger number
	if [ "$#" -ge 1 ]; then
		ledger=$1
	else
		ledger="$(cd "$(dirname "${BASH_SOURCE[0]}")/../Sources/ApproverCore" && pwd)/Ledger.swift" || return 1
	fi
	[ -r "$ledger" ] || { echo "epoch.sh: cannot read the Ledger" >&2; return 1; }
	number=$(sed -n 's/^public let securityEpoch = \([1-9][0-9]*\)$/\1/p' "$ledger") || return 1
	case $number in
	'' | *[!0-9]* | 0*)
		echo "epoch.sh: no public let securityEpoch line in the Ledger" >&2
		return 1
		;;
	esac
	printf '%s\n' "$number"
}

# approver_epoch_groups <teamID> [ledger] prints the keychain access groups
# the entitlement lists for that team (ruling B9): only e1 at epoch 1, eN and
# eN-1 from epoch 2 — never more, so an older helper cannot reach two epochs
# back.
approver_epoch_groups() {
	[ "$#" -ge 1 ] || { echo "epoch.sh: approver_epoch_groups needs the team identifier" >&2; return 64; }
	[ -n "$1" ] || { echo "epoch.sh: approver_epoch_groups needs a non-empty team identifier" >&2; return 64; }
	local team=$1 e i
	if [ "$#" -ge 2 ]; then
		e=$(approver_epoch "$2") || return 1
	else
		e=$(approver_epoch) || return 1
	fi
	case $e in
	'' | *[!0-9]* | 0*) return 1 ;;
	esac
	i=$e
	while [ "$i" -ge 1 ] && [ "$i" -ge $((e - 1)) ]; do
		printf '%s.dev.shadow.tailkeeper.approver.e%s\n' "$team" "$i"
		i=$((i - 1))
	done
}
