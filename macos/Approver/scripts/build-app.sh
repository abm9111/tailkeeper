#!/bin/bash
# Builds tailkeeper Approver.app (ruling B11). Without --adhoc this is the
# owner's signed build: it needs the Developer ID Application certificate in
# the keychain and the provisioning profile path in APPROVER_PROFILE, and it
# embeds the profile. --adhoc signs with "-" from the test Team ID: CI and
# checks only, because the keychain does not work in such a bundle. The Team
# ID is read from the profile into the build folder only and never printed.
# SWIFT_BUILD_FLAGS adds flags to swift build (for example --disable-sandbox
# on a host whose SwiftPM sandbox cannot start); it is empty by default.
set -euo pipefail

adhoc=false
acceptance=false
out=""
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
out=${out:-"$here/build"}
app="$out/tailkeeper Approver.app"
version=$(git -C "$here/../.." describe --tags --always 2>/dev/null || echo dev)

# The security epoch of this build (ruling B9): the entitlement lists this
# epoch's access group and, above epoch 1, the one before.
epoch=1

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
rm -rf "$app"
mkdir -p "$app/Contents/MacOS"
cp "$binary" "$app/Contents/MacOS/approver"
chmod 0755 "$app/Contents/MacOS/approver"
sed "s/@VERSION@/$version/g" "$here/app/Info.plist" > "$app/Contents/Info.plist"

entitlements="$out/approver.entitlements"
sign_args=()
if $adhoc; then
	team=ABCDE12345
	identity=-
else
	profile=${APPROVER_PROFILE:?build-app.sh: set APPROVER_PROFILE to the Developer ID provisioning profile}
	decoded=$(mktemp "$out/profile.XXXXXX")
	security cms -D -i "$profile" > "$decoded"
	identifier=$(plutil -extract Entitlements.application-identifier raw -o - "$decoded")
	team=${identifier%%.*}
	rm -f "$decoded"
	cp "$profile" "$app/Contents/embedded.provisionprofile"
	identity="Developer ID Application"
	sign_args=(--timestamp)
fi

groups=""
e=$epoch
while [ "$e" -ge 1 ]; do
	groups="$groups		<string>$team.dev.shadow.tailkeeper.approver.e$e</string>
"
	e=$((e - 1))
done
# The group lines carry newlines, so they travel through the environment: an
# awk -v assignment cannot hold one, and the names must not collide with a
# shell variable (GROUPS is bash's own group-id array).
APPROVER_TEAM="$team" APPROVER_GROUPS="$groups" awk \
	'{ gsub(/@TEAM@/, ENVIRON["APPROVER_TEAM"]); gsub(/@GROUPS@/, ENVIRON["APPROVER_GROUPS"]); print }' \
	"$here/app/approver.entitlements.in" > "$entitlements"

# $identity is one word by construction, so its expansion is unquoted.
# shellcheck disable=SC2086
codesign --force --options runtime "${sign_args[@]+"${sign_args[@]}"}" \
	--entitlements "$entitlements" --sign "$identity" "$app"
echo "build-app.sh: built $app"
