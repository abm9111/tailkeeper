#!/bin/bash
# The negative controls for check-bundle.sh (review 3, I1 and I2): a check
# that has only ever seen a good bundle proves nothing, so this first
# requires the check to pass the bundle it was given, then re-signs ad-hoc
# copies of it with the four defects the check must refuse — get-task-allow
# among the entitlement keys, no hardened runtime, an extra keychain group,
# and a sandbox switched off — and requires the release mode to refuse an
# ad-hoc bundle. It also checks epoch.sh against the group rules for epochs
# 1, 2 and 3 (review 1 I-3). Every signature here is ad hoc; nothing here
# touches a certificate, a provisioning profile or a keychain.
set -euo pipefail

[ "$#" -eq 1 ] || { echo "usage: check-bundle-test.sh <ad-hoc app bundle>" >&2; exit 64; }
app=$1
[ -d "$app" ] || { echo "check-bundle-test.sh: $app is not a bundle directory" >&2; exit 1; }

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck disable=SC1091
. "$here/epoch.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

die() {
	echo "check-bundle-test.sh: $1" >&2
	exit 1
}

# The control first: the check must pass the bundle it is about to see
# copies of, or every refusal below means nothing.
bash "$here/check-bundle.sh" --adhoc "$app" >/dev/null ||
	die "the good ad-hoc bundle does not pass its own check"

# epoch.sh: only e1 at epoch 1, eN then eN-1 above it, never two back.
epoch_groups_for() {
	ledger="$work/Ledger-e$1.swift"
	printf 'public let securityEpoch = %s\n' "$1" > "$ledger"
	APPROVER_LEDGER="$ledger" approver_epoch_groups ABCDE12345
}
[ "$(epoch_groups_for 1)" = "ABCDE12345.dev.shadow.tailkeeper.approver.e1" ] ||
	die "epoch.sh does not list exactly e1 at epoch 1"
[ "$(epoch_groups_for 2)" = "ABCDE12345.dev.shadow.tailkeeper.approver.e2
ABCDE12345.dev.shadow.tailkeeper.approver.e1" ] ||
	die "epoch.sh does not list e2 then e1 at epoch 2"
[ "$(epoch_groups_for 3)" = "ABCDE12345.dev.shadow.tailkeeper.approver.e3
ABCDE12345.dev.shadow.tailkeeper.approver.e2" ] ||
	die "epoch.sh at epoch 3 lists more than the current group and the one before"
echo "check-bundle-test.sh: epoch.sh lists e1, then e2+e1, then e3+e2"

# The bundle plants: each copy gets one defect and must be refused, with the
# refusal naming the defect.
codesign -d --entitlements :- "$app" > "$work/original.raw" 2>/dev/null
plutil -convert xml1 -o "$work/original.plist" "$work/original.raw"

plant() { # plant <name> <expected refusal fragment> <plistbuddy command>
	name=$1
	want=$2
	shift 2
	dir="$work/$name.app"
	cp -R "$app" "$dir"
	ents="$work/$name.entitlements"
	cp "$work/original.plist" "$ents"
	/usr/libexec/PlistBuddy -c "$1" "$ents"
	codesign --force -s - --options runtime --entitlements "$ents" "$dir" >/dev/null 2>&1
	if out=$(bash "$here/check-bundle.sh" --adhoc "$dir" 2>&1); then
		die "the $name plant passed the check"
	fi
	case $out in
	*"$want"*) ;;
	*) die "the $name plant was refused for the wrong reason: $out" ;;
	esac
	echo "check-bundle-test.sh: the $name plant is refused, as it must be"
}

plant get-task-allow \
	"the entitlement keys are not exactly the five ruling B11 names" \
	"Add :get-task-allow bool true"
plant app-sandbox-off \
	"com.apple.security.app-sandbox is not true" \
	"Set :com.apple.security.app-sandbox false"
plant extra-group \
	"the keychain access groups are not exactly this epoch's" \
	"Add :keychain-access-groups: string ABCDE12345.dev.shadow.tailkeeper.approver.extra"

# Without the hardened runtime: re-signed with the same entitlements and no
# runtime option.
dir="$work/no-hardened.app"
cp -R "$app" "$dir"
codesign --force -s - --entitlements "$work/original.plist" "$dir" >/dev/null 2>&1
if out=$(bash "$here/check-bundle.sh" --adhoc "$dir" 2>&1); then
	die "the no-hardened plant passed the check"
fi
case $out in
*"the hardened-runtime flag is missing"*) ;;
*) die "the no-hardened plant was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: the no-hardened plant is refused, as it must be"

# The release mode must refuse an ad-hoc bundle: it is not the artifact the
# owner notarises (review 3, plant P11).
if bash "$here/check-bundle.sh" --release "$app" >/dev/null 2>&1; then
	die "an ad-hoc bundle passed the release check"
fi
echo "check-bundle-test.sh: the release check refuses an ad-hoc bundle, as it must"

echo "check-bundle-test.sh: every control behaved"
