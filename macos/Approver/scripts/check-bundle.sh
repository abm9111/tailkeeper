#!/bin/bash
# Checks the shape of a built tailkeeper Approver.app (ruling B11). --adhoc
# is CI's mode: the signature verifies strictly, the hardened-runtime flag is
# set, there is no symlink and no Contents/Frameworks, the identifier and the
# executable are the ones the profile grants, the entitlement keys are
# exactly the five S0-proven names with no get-task-allow among them, the
# sandbox and the network client are true by value, the application
# identifier pairs the team with the helper, and the keychain groups are
# exactly this epoch's (from epoch.sh, so a bump is never missed). --release
# is the owner's mode, run before notarising (review 3, I1; agy review M-1): it
# additionally requires a Developer ID Application signature whose team equals
# the entitlement team and is not the test team, verifies the full Developer ID
# designated requirement with codesign -R=, checks an embedded provisioning
# profile for the same team, application identifier and keychain groups, and
# requires a closed file list with no Mach-O outside Contents/MacOS. Nothing
# the check reads is printed but the verdicts: no Team ID, no entitlement
# value, no certificate.
set -euo pipefail

mode=""
case ${1:-} in
--adhoc) mode=adhoc ;;
--release) mode=release ;;
*) echo "usage: check-bundle.sh --adhoc|--release <app>" >&2; exit 64 ;;
esac
shift
[ "$#" -eq 1 ] || { echo "usage: check-bundle.sh --adhoc|--release <app>" >&2; exit 64; }
app=$1
[ -d "$app" ] || { echo "check-bundle.sh: $app is not a bundle directory" >&2; exit 1; }

# The access groups come from the same source the build used (review 1 I-3):
# ApproverCore's Ledger.swift, through epoch.sh.
# shellcheck disable=SC1091
. "$(dirname "$0")/epoch.sh"

fail() {
	echo "check-bundle.sh: $1" >&2
	exit 1
}

ents=""
formatted=""
decoded=""
unsigned=""
trap 'rm -f "$ents" "$formatted" "$decoded" "$unsigned"' EXIT

if ! codesign --verify --strict "$app" >/dev/null 2>&1; then
	fail "the signature does not verify (codesign --verify --strict refused the bundle)"
fi
# -dvv, not -dv: the Authority= lines the release branch reads appear only at
# the second verbosity level.
display=$(codesign -dvv "$app" 2>&1 || true)
case $display in
*"runtime)"*) ;;
*) fail "the hardened-runtime flag is missing" ;;
esac
symlink=$(find "$app" -type l -print -quit) ||
	fail "could not inspect the bundle for symlinks"
if [ -n "$symlink" ]; then
	fail "the bundle contains a symlink"
fi
if [ -e "$app/Contents/Frameworks" ]; then
	fail "the bundle has Contents/Frameworks"
fi

identifier=$(/usr/libexec/PlistBuddy -c "Print :CFBundleIdentifier" "$app/Contents/Info.plist")
[ "$identifier" = "dev.shadow.tailkeeper.approver" ] ||
	fail "the bundle identifier is not dev.shadow.tailkeeper.approver"
[ -x "$app/Contents/MacOS/approver" ] || fail "the executable is not Contents/MacOS/approver"

ents=$(mktemp)
formatted=$(mktemp)
codesign -d --entitlements :- "$app" > "$ents" 2>/dev/null
[ -s "$ents" ] || fail "the bundle carries no entitlements"
# codesign writes the entitlements as one line; plutil re-indents them so
# the key and value extraction can be line-based.
plutil -convert xml1 -o "$formatted" "$ents"

keys=$(sed -n 's|^[[:space:]]*<key>\(.*\)</key>|\1|p' "$formatted" | sort)
expected_keys=$(printf '%s\n' \
	com.apple.security.app-sandbox \
	com.apple.security.network.client \
	com.apple.application-identifier \
	com.apple.developer.team-identifier \
	keychain-access-groups | sort)
[ "$keys" = "$expected_keys" ] || fail "the entitlement keys are not exactly the five ruling B11 names"

team=$(/usr/libexec/PlistBuddy -c "Print :com.apple.developer.team-identifier" "$formatted")
[ -n "$team" ] || fail "the team identifier entitlement is missing"
if [ "$mode" = adhoc ]; then
	[ "$team" = "ABCDE12345" ] || fail "an ad-hoc bundle must carry the test team identifier"
fi

# The values, not only the names (review 3, plants P4-P6): the sandbox and
# the network client must be on, and the application identifier must pair
# this team with the helper.
[ "$(/usr/libexec/PlistBuddy -c "Print :com.apple.security.app-sandbox" "$formatted")" = "true" ] ||
	fail "com.apple.security.app-sandbox is not true"
[ "$(/usr/libexec/PlistBuddy -c "Print :com.apple.security.network.client" "$formatted")" = "true" ] ||
	fail "com.apple.security.network.client is not true"
app_id=$(/usr/libexec/PlistBuddy -c "Print :com.apple.application-identifier" "$formatted")
[ "$app_id" = "$team.dev.shadow.tailkeeper.approver" ] ||
	fail "the application identifier does not pair the team with dev.shadow.tailkeeper.approver"

# The access groups of this epoch (ruling B9): the current group and, above
# epoch 1, the one before — from epoch.sh, never a copy. Captured in a
# variable first: under set -e a process substitution would swallow a
# failing epoch read (final F3, VIGIL CODE-002).
expected_groups=$(approver_epoch_groups "$team") ||
	fail "could not read the security epoch"
[ -n "$expected_groups" ] ||
	fail "epoch.sh produced no keychain access group"
actual_groups=$(sed -n '/<key>keychain-access-groups<\/key>/,/<\/array>/p' "$formatted" |
	sed -n 's|^[[:space:]]*<string>\(.*\)</string>|\1|p')
[ "$actual_groups" = "$expected_groups" ] ||
	fail "the keychain access groups are not exactly this epoch's"

if [ "$mode" = release ]; then
	case $display in
	*"Authority=Developer ID Application"*) ;;
	*) fail "the release bundle is not signed with Developer ID Application" ;;
	esac
	signer_team=$(printf '%s\n' "$display" | sed -n 's/^TeamIdentifier=//p')
	[ -n "$signer_team" ] || fail "the signature names no team identifier"
	[ "$signer_team" != "ABCDE12345" ] || fail "the release bundle is signed with the test team identifier"
	[ "$signer_team" = "$team" ] || fail "the signing team is not the entitlement team"
	case $team in
	[A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9]) ;;
	*) fail "the team identifier is not ten upper-case letters or digits" ;;
	esac
	if ! codesign --verify --strict -R="anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"$team\" and identifier \"dev.shadow.tailkeeper.approver\"" "$app" >/dev/null 2>&1; then
		fail "the release signature does not satisfy the Developer ID requirement"
	fi
	[ -f "$app/Contents/embedded.provisionprofile" ] ||
		fail "the release bundle carries no embedded provisioning profile"
	decoded=$(mktemp)
	security cms -D -i "$app/Contents/embedded.provisionprofile" > "$decoded"
	profile_team=$(plutil -extract TeamIdentifier.0 raw -o - "$decoded") ||
		fail "the embedded profile names no team identifier"
	[ "$profile_team" = "$team" ] || fail "the embedded profile is for another team"
	profile_app_id=$(plutil -extract 'Entitlements.com\.apple\.application-identifier' raw -o - "$decoded") ||
		fail "the embedded profile names no application identifier entitlement"
	[ "$profile_app_id" = "$team.dev.shadow.tailkeeper.approver" ] ||
		fail "the embedded profile's application identifier is not the helper's"
	profile_groups=$(plutil -extract 'Entitlements.keychain-access-groups' json -o - "$decoded") ||
		fail "the embedded profile grants no keychain access group array"
	profile_group_list=$(tr -d '[]" \t\r' <<< "$profile_groups" | tr ',' '\n')
	group_under_team=false
	groups_wildcard=false
	while IFS= read -r group; do
		case $group in
		"$team."*) group_under_team=true ;;
		esac
		if [ "$group" = "$team.*" ]; then
			groups_wildcard=true
		fi
	done <<< "$profile_group_list"
	$group_under_team ||
		fail "the embedded profile grants no keychain access group under the team"
	if ! $groups_wildcard; then
		every_group=true
		while IFS= read -r wanted; do
			[ -n "$wanted" ] || continue
			matched=false
			while IFS= read -r granted; do
				if [ "$granted" = "$wanted" ]; then
					matched=true
					break
				fi
			done <<< "$profile_group_list"
			if ! $matched; then
				every_group=false
				break
			fi
		done <<< "$expected_groups"
		$every_group ||
			fail "the embedded profile does not grant every keychain access group this epoch needs"
	fi
	# A closed file list (review 3, plant P13b): every Mach-O in the bundle
	# lives in Contents/MacOS. Captured in a variable first: under set -e a
	# process substitution would swallow a failing find (final F3, M-2).
	file_list=$(find "$app" -type f -exec file {} +)
	while IFS= read -r listed; do
		case $listed in
		"$app/Contents/MacOS/"*) ;;
		*Mach-O*) fail "the bundle holds a Mach-O outside Contents/MacOS" ;;
		esac
	done <<< "$file_list"
fi

# The names are matched at word boundaries, and three short ones are left
# out: released code already carries the words "either" (a Requirement case),
# "keys" and "keychain" (the Keychain's own status text), so those three
# would refuse every release. The 10 checked names cannot appear in a
# binary built without --acceptance. The scan reads a copy with the code
# signature removed: a Developer ID signature embeds Apple's certificates,
# whose policy text says "assumes acceptance of the then applicable standard
# terms", and that is not code. An ad-hoc signature carries no certificate,
# so only the owner's signed build showed this.
binary="$app/Contents/MacOS/approver"
unsigned=$(mktemp)
cp "$binary" "$unsigned"
codesign --remove-signature "$unsigned" 2>/dev/null ||
	fail "could not strip the signature from a copy of the binary for the probe scan"
for name in sign-p sign-b no-second-sheet biometric-only exists-uiskip clamshell popup cleanup cancel-sheet acceptance; do
	if LC_ALL=C grep -a -q -w -F -- "$name" "$unsigned"; then
		fail "the binary names the acceptance probe $name; build without --acceptance"
	fi
done

echo "check-bundle.sh: $app is a well-shaped bundle"
