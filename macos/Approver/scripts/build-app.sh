#!/bin/bash
# Builds tailkeeper Approver.app (ruling B11). Without --adhoc this is the
# owner's signed build: it needs the Developer ID Application certificate in
# the keychain and the provisioning profile path in APPROVER_PROFILE, and it
# embeds the profile. --adhoc signs with "-" from the test Team ID: CI and
# checks only, because the keychain does not work in such a bundle. The Team
# ID is read from the profile into the build folder's temporary directory
# only and never printed.
#
# Each variant lands in its own folder (review 3, I2): --acceptance in
# build/acceptance whatever the signing mode, --adhoc in build/adhoc, and the
# owner's build in build/release — so a probe bundle can never be mistaken
# for a release and a check build can never delete a signed one. The bundle
# is assembled in a temporary folder the EXIT trap removes, the decoded
# profile included; it moves into place only after signing succeeded.
#
# SWIFT_BUILD_FLAGS adds flags to swift build (for example --disable-sandbox
# on a host whose SwiftPM sandbox cannot start); it is empty by default.
set -euo pipefail

adhoc=false
acceptance=false
out=""
profile=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	--adhoc) adhoc=true ;;
	--acceptance) acceptance=true ;;
	--out)
		[ "$#" -ge 2 ] || { echo "build-app.sh: --out needs a directory" >&2; exit 64; }
		out=$2
		shift
		;;
	*)
		echo "build-app.sh: unknown argument $1" >&2
		exit 64
		;;
	esac
	shift
done

here=$(cd "$(dirname "$0")/.." && pwd)
repo=$(cd "$here/../.." && pwd)
if $acceptance; then
	out=${out:-"$here/build/acceptance"}
elif $adhoc; then
	out=${out:-"$here/build/adhoc"}
else
	out=${out:-"$here/build/release"}
fi
app="tailkeeper Approver.app"

# The provisioning profile must be readable before anything builds (review 3,
# I5): a wrong APPROVER_PROFILE must not cost a full universal build.
if ! $adhoc; then
	profile=${APPROVER_PROFILE:-}
	[ -n "$profile" ] || { echo "build-app.sh: set APPROVER_PROFILE to the Developer ID provisioning profile" >&2; exit 64; }
	[ -f "$profile" ] || { echo "build-app.sh: no provisioning profile at APPROVER_PROFILE" >&2; exit 1; }
fi

# The versions the bundle carries (review 3, M6; final F3): the short
# version comes only from a tag that is exactly vX.Y.Z — the old glob also
# accepted v1.2.3-rc1, and any tag text could inject plist content — taken
# as the newest such tag, so tag the release before building (final F3,
# M-9); otherwise the bundle reports 0.0.0. The build version is the number
# of commits, so both stay numeric.
short=$(git -C "$repo" tag -l --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -n 1 || true)
short=${short#v}
[ -n "$short" ] || short=0.0.0
build=$(git -C "$repo" rev-list --count HEAD 2>/dev/null || echo 0)

# One source of the security epoch (review 1 I-3 and review 3 I7): the
# entitlement groups come from ApproverCore's Ledger.swift through epoch.sh,
# so a bump cannot leave this script at an old epoch.
# shellcheck disable=SC1091
. "$here/scripts/epoch.sh"

swift_flags=()
if [ -n "${SWIFT_BUILD_FLAGS:-}" ]; then
	# The caller's SWIFT_BUILD_FLAGS is split into words on purpose.
	read -r -a swift_flags <<< "$SWIFT_BUILD_FLAGS"
fi
if $acceptance; then
	swift_flags+=(-Xswiftc -DAPPROVER_ACCEPTANCE)
fi

swift build -c release --arch arm64 --arch x86_64 --product approver \
	--package-path "$here" "${swift_flags[@]+"${swift_flags[@]}"}"

# The same flags pick the same build directory, wherever this SwiftPM puts it.
bin_dir=$(swift build -c release --arch arm64 --arch x86_64 --product approver \
	--package-path "$here" --show-bin-path)
binary="$bin_dir/approver"
[ -f "$binary" ] || { echo "build-app.sh: swift build produced no approver binary" >&2; exit 1; }

mkdir -p "$out"
tmp=$(mktemp -d "$out/.build.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
bundle="$tmp/$app"
mkdir -p "$bundle/Contents/MacOS"
cp "$binary" "$bundle/Contents/MacOS/approver"
chmod 0755 "$bundle/Contents/MacOS/approver"
sed -e "s|@SHORT_VERSION@|$short|" -e "s|@BUILD_VERSION@|$build|" \
	"$here/app/Info.plist" > "$bundle/Contents/Info.plist"
if $acceptance; then
	# A different visible name too, so a probe build cannot be mistaken for
	# the release on screen either (review 3, I2).
	/usr/libexec/PlistBuddy -c 'Set :CFBundleName tailkeeper Approver (acceptance)' "$bundle/Contents/Info.plist"
fi

entitlements="$tmp/approver.entitlements"
sign_args=()
if $adhoc; then
	team=ABCDE12345
	identity="-"
else
	decoded="$tmp/profile.plist"
	security cms -D -i "$profile" > "$decoded"
	# The Team ID comes from the profile's TeamIdentifier, the one place the
	# spike read it from (review 3, C1): profiles carry no
	# Entitlements.application-identifier to take it from.
	team=$(plutil -extract TeamIdentifier.0 raw -o - "$decoded")
	[ -n "$team" ] || { echo "build-app.sh: the profile names no team identifier" >&2; exit 1; }
	# The entitlement keys are read the way Apple writes them (review 4, D-C2):
	# the dots in their names are escaped, because plutil treats unescaped dots
	# as path separators and a real-shaped profile has no such path.
	identifier=$(plutil -extract 'Entitlements.com\.apple\.application-identifier' raw -o - "$decoded") ||
		{ echo "build-app.sh: the profile names no application identifier entitlement" >&2; exit 1; }
	[ "$identifier" = "$team.dev.shadow.tailkeeper.approver" ] ||
		{ echo "build-app.sh: the profile's application identifier is not the helper's" >&2; exit 1; }
	profile_groups=$(plutil -extract 'Entitlements.keychain-access-groups' json -o - "$decoded") ||
		{ echo "build-app.sh: the profile grants no keychain access group array" >&2; exit 1; }
	# The array's entries one per line, captured in a variable first: under
	# set -e a process substitution's producer failure would be invisible
	# (final F3, VIGIL CODE-002).
	profile_group_list=$(tr -d '[]" \t\r' <<< "$profile_groups" | tr ',' '\n')
	# A prefix check over the array's entries, never a grep over the whole
	# profile: the application identifier line alone would satisfy a grep
	# while the groups themselves belong to another team.
	group_under_team=false
	while IFS= read -r group; do
		case $group in
		"$team."*) group_under_team=true ;;
		esac
	done <<< "$profile_group_list"
	$group_under_team ||
		{ echo "build-app.sh: the profile grants no keychain access group under the team" >&2; exit 1; }
	# Every group this epoch needs (final F3, M-1; re-check G): the profile
	# wildcard covers the team, or the profile grants each group epoch.sh
	# lists as an exact whole entry — neither another app's group nor a
	# longer suffix like e10 satisfies e1.
	epoch_groups=$(approver_epoch_groups "$team") || exit 1
	[ -n "$epoch_groups" ] || { echo "build-app.sh: epoch.sh produced no keychain access group" >&2; exit 1; }
	groups_wildcard=false
	while IFS= read -r group; do
		if [ "$group" = "$team.*" ]; then
			groups_wildcard=true
		fi
	done <<< "$profile_group_list"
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
		done <<< "$epoch_groups"
		$every_group ||
			{ echo "build-app.sh: the profile does not grant every keychain access group this epoch needs" >&2; exit 1; }
	fi
	cp "$profile" "$bundle/Contents/embedded.provisionprofile"
	identity="Developer ID Application"
	sign_args=(--timestamp)
fi

# The entitlement groups, captured in a variable first: under set -e a
# process substitution would swallow a failing epoch read (final F3, M-2).
groups=$(approver_epoch_groups "$team") || exit 1
[ -n "$groups" ] || { echo "build-app.sh: epoch.sh produced no keychain access group" >&2; exit 1; }
group_lines=""
while IFS= read -r group; do
	[ -n "$group" ] || continue
	group_lines="$group_lines		<string>$group</string>
"
done <<< "$groups"
[ -n "$group_lines" ] || { echo "build-app.sh: rendered no keychain access group" >&2; exit 1; }
# The group lines carry newlines, so they travel through the environment: an
# awk -v assignment cannot hold one, and the names must not collide with a
# shell variable (GROUPS is bash's own group-id array).
APPROVER_TEAM="$team" APPROVER_GROUPS="$group_lines" awk \
	'{ gsub(/@TEAM@/, ENVIRON["APPROVER_TEAM"]); gsub(/@GROUPS@/, ENVIRON["APPROVER_GROUPS"]); print }' \
	"$here/app/approver.entitlements.in" > "$entitlements"

codesign --force --options runtime "${sign_args[@]+"${sign_args[@]}"}" \
	--entitlements "$entitlements" --sign "$identity" "$bundle"

rm -rf "${out:?}/${app:?}"
mv "$bundle" "${out:?}/${app:?}"
echo "build-app.sh: built ${out:?}/${app:?}"
