#!/bin/bash
# Checks the shape of a built tailkeeper Approver.app (ruling B11): the
# signature verifies strictly, the hardened-runtime flag is set, there is no
# symlink and no Contents/Frameworks, the identifier and the executable are
# the ones the profile grants, the entitlement keys are exactly the five
# ruling B11 names with no get-task-allow among them, the keychain groups are
# exactly this epoch's, and the binary names no acceptance probe (ruling
# B13). Nothing the check reads is printed but the verdicts: no Team ID, no
# entitlement value, no certificate.
set -euo pipefail

adhoc=false
if [ "${1:-}" = "--adhoc" ]; then
	adhoc=true
	shift
fi
[ "$#" -eq 1 ] || { echo "usage: check-bundle.sh [--adhoc] <app>" >&2; exit 64; }
app=$1
[ -d "$app" ] || { echo "check-bundle.sh: $app is not a bundle directory" >&2; exit 1; }

fail() {
	echo "check-bundle.sh: $1" >&2
	exit 1
}

if ! codesign --verify --strict "$app" >/dev/null 2>&1; then
	fail "the signature does not verify (codesign --verify --strict refused the bundle)"
fi
display=$(codesign -dv "$app" 2>&1 || true)
case $display in
*"runtime)"*) ;;
*) fail "the hardened-runtime flag is missing" ;;
esac
if find "$app" -type l -print -quit | grep -q .; then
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
trap 'rm -f "$ents"' EXIT
codesign -d --entitlements :- "$app" > "$ents" 2>/dev/null
[ -s "$ents" ] || fail "the bundle carries no entitlements"

# codesign writes the entitlements as one line; plutil re-indents them so
# the key extraction can be line-based.
keys=$(plutil -convert xml1 -o - "$ents" | sed -n 's|^[[:space:]]*<key>\(.*\)</key>|\1|p' | sort)
expected_keys=$(printf '%s\n' \
	com.apple.security.app-sandbox \
	com.apple.security.network.client \
	com.apple.application-identifier \
	com.apple.developer.team-identifier \
	com.apple.security.keychain-access-groups | sort)
[ "$keys" = "$expected_keys" ] || fail "the entitlement keys are not exactly the five ruling B11 names"

team=$(/usr/libexec/PlistBuddy -c "Print :com.apple.developer.team-identifier" "$ents")
[ -n "$team" ] || fail "the team identifier entitlement is missing"
if $adhoc; then
	[ "$team" = "ABCDE12345" ] || fail "an ad-hoc bundle must carry the test team identifier"
fi

# The access groups of this epoch (ruling B9): the current group and, above
# epoch 1, the one before.
epoch=1
expected_groups=()
e=$epoch
while [ "$e" -ge 1 ]; do
	expected_groups+=("$team.dev.shadow.tailkeeper.approver.e$e")
	e=$((e - 1))
done
# PlistBuddy prints the array with a header and footer; the re-indented
# plist's own string lines are the exact entries.
actual_groups=$(plutil -convert xml1 -o - "$ents" |
	sed -n '/com.apple.security.keychain-access-groups/,/<\/array>/p' |
	sed -n 's|^[[:space:]]*<string>\(.*\)</string>|\1|p')
[ "$actual_groups" = "${expected_groups[*]}" ] ||
	fail "the keychain access groups are not exactly this epoch's"

# The names are matched at word boundaries, and three short ones are left
# out: released code already carries the words "either" (a Requirement case),
# "keys" and "keychain" (the Keychain's own status text), so those three
# would refuse every release. The eight checked names cannot appear in a
# binary built without --acceptance.
binary="$app/Contents/MacOS/approver"
for name in sign-p sign-b no-second-sheet biometric-only exists-uiskip clamshell popup cleanup acceptance; do
	if LC_ALL=C grep -a -q -w -F -- "$name" "$binary"; then
		fail "the binary names the acceptance probe $name; build without --acceptance"
	fi
done

echo "check-bundle.sh: $app is a well-shaped bundle"
