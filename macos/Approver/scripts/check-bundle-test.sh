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

# The owner's build against a stub toolchain (review 4, D-C2): no
# certificate, no real profile, no real swift — stubs stand in, and
# build-app.sh must read the profile's entitlement keys the way Apple
# writes them and refuse a profile of another team. The stub swift copies
# the ad-hoc bundle's binary, so the rendered entitlements can be read back
# from the stub-signed bundle.
write_stub_profile() { # write_stub_profile <file> <team> <app-id team> <group team>
	cat > "$1" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>TeamIdentifier</key>
	<array>
		<string>$2</string>
	</array>
	<key>Entitlements</key>
	<dict>
		<key>com.apple.application-identifier</key>
		<string>$3.dev.shadow.tailkeeper.approver</string>
		<key>com.apple.developer.team-identifier</key>
		<string>$2</string>
		<key>keychain-access-groups</key>
		<array>
			<string>$4.dev.shadow.tailkeeper.approver.e1</string>
		</array>
	</dict>
</dict>
</plist>
PLIST
}
stub_bin="$work/stubbin"
mkdir -p "$stub_bin"
cat > "$stub_bin/swift" <<'STUB'
#!/bin/bash
# Stub swift for the owner-build control: --show-bin-path prints a fixed
# build folder, any build call copies the given binary into it as approver.
set -euo pipefail
for arg in "$@"; do
	if [ "$arg" = "--show-bin-path" ]; then
		printf '%s\n' "$STUB_SWIFT_BIN_DIR"
		exit 0
	fi
done
mkdir -p "$STUB_SWIFT_BIN_DIR"
cp "$STUB_SWIFT_BINARY" "$STUB_SWIFT_BIN_DIR/approver"
STUB
cat > "$stub_bin/security" <<'STUB'
#!/bin/bash
# Stub security for the controls: cms -D -i prints the profile named by
# STUB_SECURITY_PROFILE instead of touching a real one.
set -euo pipefail
[ "${1:-}" = "cms" ] || { echo "stub security: only cms is stubbed" >&2; exit 64; }
cat "$STUB_SECURITY_PROFILE"
STUB
cat > "$stub_bin/codesign" <<'STUB'
#!/bin/bash
# Stub codesign for the owner-build control: whatever identity
# build-app.sh asks for, signs ad hoc — the only signing these controls
# are allowed.
set -euo pipefail
entitlements=""
target=""
while [ "$#" -gt 0 ]; do
	case $1 in
	--entitlements)
		entitlements=$2
		shift 2
		;;
	--sign)
		shift 2
		;;
	--force | --options | --timestamp | runtime | -)
		shift
		;;
	*)
		target=$1
		shift
		;;
	esac
done
exec /usr/bin/codesign --force -s - --options runtime --entitlements "$entitlements" "$target"
STUB
chmod +x "$stub_bin/swift" "$stub_bin/security" "$stub_bin/codesign"

export STUB_SWIFT_BIN_DIR="$work/binout"
export STUB_SWIFT_BINARY="$app/Contents/MacOS/approver"
stub_out="$work/stubout"
good_profile="$work/profile-good.plist"
write_stub_profile "$good_profile" ABCDE12345 ABCDE12345 ABCDE12345
if ! out=$(PATH="$stub_bin:$PATH" APPROVER_PROFILE="$good_profile" STUB_SECURITY_PROFILE="$good_profile" \
	bash "$here/build-app.sh" --out "$stub_out" 2>&1); then
	die "the owner build refuses a profile in the real key shape: $out"
fi
[ -x "$stub_out/tailkeeper Approver.app/Contents/MacOS/approver" ] ||
	die "the owner build produced no bundle from the stub profile"
codesign -d --entitlements :- "$stub_out/tailkeeper Approver.app" > "$work/stub.raw" 2>/dev/null
plutil -convert xml1 -o "$work/stub.plist" "$work/stub.raw"
stub_keys=$(sed -n 's|^[[:space:]]*<key>\(.*\)</key>|\1|p' "$work/stub.plist" | sort)
expected_keys=$(printf '%s\n' \
	com.apple.security.app-sandbox \
	com.apple.security.network.client \
	com.apple.application-identifier \
	com.apple.developer.team-identifier \
	keychain-access-groups | sort)
[ "$stub_keys" = "$expected_keys" ] ||
	die "the rendered entitlements are not exactly the S0 key list"
stub_app_id=$(/usr/libexec/PlistBuddy -c "Print :com.apple.application-identifier" "$work/stub.plist")
[ "$stub_app_id" = "ABCDE12345.dev.shadow.tailkeeper.approver" ] ||
	die "the rendered application identifier does not pair the stub team with the helper"
echo "check-bundle-test.sh: the owner build renders the S0 entitlement keys from the stub profile"

wrong_identifier="$work/profile-wrong-identifier.plist"
write_stub_profile "$wrong_identifier" ABCDE12345 ZZZZZZZZZZ ABCDE12345
if out=$(PATH="$stub_bin:$PATH" APPROVER_PROFILE="$wrong_identifier" STUB_SECURITY_PROFILE="$wrong_identifier" \
	bash "$here/build-app.sh" --out "$work/stubout2" 2>&1); then
	die "the owner build accepted a profile whose application identifier is another team's"
fi
case $out in
*"the profile's application identifier is not the helper's"*) ;;
*) die "the wrong application identifier was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: the owner build refuses a profile whose application identifier is another team's"

other_groups="$work/profile-other-team-groups.plist"
write_stub_profile "$other_groups" ABCDE12345 ABCDE12345 ZZZZZZZZZZ
if out=$(PATH="$stub_bin:$PATH" APPROVER_PROFILE="$other_groups" STUB_SECURITY_PROFILE="$other_groups" \
	bash "$here/build-app.sh" --out "$work/stubout3" 2>&1); then
	die "the owner build accepted a profile whose keychain groups belong to another team"
fi
case $out in
*"grants no keychain access group under the team"*) ;;
*) die "the other-team groups were refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: the owner build refuses keychain groups of another team"

# The release-mode branches with a faked codesign display (review 4, N-3,
# plants W8 and W9): the release check needs a Developer ID signature and a
# real profile, neither of which may appear here, so the fixture's display
# comes from a stub codesign -dv and the profile decode from a stub
# security, while the strict verify, the entitlements and the file list stay
# real. The fixture carries a made-up team, because the release mode
# refuses the test team by name.
release_bin="$work/releasebin"
mkdir -p "$release_bin"
cat > "$release_bin/codesign" <<'STUB'
#!/bin/bash
# Stub codesign for the release-mode controls: -dv prints the canned
# display, --verify and everything else pass through to the real codesign.
set -euo pipefail
if [ "${1:-}" = "-dv" ] || { [ "${1:-}" = "-d" ] && [ "${2:-}" = "-v" ]; }; then
	printf '%s\n' "$STUB_CODESIGN_DISPLAY" >&2
	exit 0
fi
exec /usr/bin/codesign "$@"
STUB
cp "$stub_bin/security" "$release_bin/security"
chmod +x "$release_bin/codesign" "$release_bin/security"
release_app="$work/release-shape.app"
cp -R "$app" "$release_app"
release_team=ZZZZZZZZZZ
printf 'not a profile: the stub security decodes whatever the fixture carries\n' \
	> "$release_app/Contents/embedded.provisionprofile"
release_ents="$work/release.entitlements"
release_groups=""
while IFS= read -r group; do
	release_groups="$release_groups		<string>$group</string>
"
done < <(approver_epoch_groups "$release_team")
APPROVER_TEAM="$release_team" APPROVER_GROUPS="$release_groups" awk \
	'{ gsub(/@TEAM@/, ENVIRON["APPROVER_TEAM"]); gsub(/@GROUPS@/, ENVIRON["APPROVER_GROUPS"]); print }' \
	"$here/../app/approver.entitlements.in" > "$release_ents"
codesign --force -s - --options runtime --entitlements "$release_ents" "$release_app" >/dev/null 2>&1
release_profile="$work/release-profile.plist"
write_stub_profile "$release_profile" "$release_team" "$release_team" "$release_team"
good_display=$(cat <<DISPLAY
Executable=$release_app/Contents/MacOS/approver
Identifier=dev.shadow.tailkeeper.approver
Format=Mach-O universal (2 architectures)
CodeDirectory v=20500 size=4096 flags=0x10000(runtime)
Authority=Developer ID Application: Fixture (ZZZZZZZZZZ)
TeamIdentifier=ZZZZZZZZZZ
DISPLAY
)
run_release() { # run_release <display> <app> [profile]: the release check under the stub display, with the fixture's own stub-decoded profile unless a control hands over another
	local profile=${3:-$release_profile}
	PATH="$release_bin:$PATH" STUB_CODESIGN_DISPLAY="$1" STUB_SECURITY_PROFILE="$profile" \
		bash "$here/check-bundle.sh" --release "$2" 2>&1
}
if ! out=$(run_release "$good_display" "$release_app"); then
	die "a release-shaped fixture with a Developer ID display does not pass the release check: $out"
fi
echo "check-bundle-test.sh: the release control passes with a Developer ID display, as it must"

wrong_authority=$(printf '%s\n' "$good_display" | sed 's/^Authority=Developer ID Application: /Authority=Software Signing: /')
if out=$(run_release "$wrong_authority" "$release_app"); then
	die "a release bundle signed by another authority passes the release check"
fi
case $out in
*"not signed with Developer ID Application"*) ;;
*) die "the other-authority bundle was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: a release bundle signed by another authority is refused, as it must be"

macho_app="$work/macho-outside.app"
cp -R "$release_app" "$macho_app"
mkdir -p "$macho_app/Contents/Resources"
cp "$app/Contents/MacOS/approver" "$macho_app/Contents/Resources/sneaky"
codesign --force -s - --options runtime --entitlements "$release_ents" "$macho_app" >/dev/null 2>&1
if out=$(run_release "$good_display" "$macho_app"); then
	die "a release bundle with a Mach-O outside Contents/MacOS passes the release check"
fi
case $out in
*"holds a Mach-O outside Contents/MacOS"*) ;;
*) die "the stray Mach-O was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: a Mach-O outside Contents/MacOS is refused, as it must be"

# The three release-mode team checks (review 5, plants P8-P10): each had no
# control, so a plant deleting the refusal survived every automated run. The
# same faked display and stub-decoded profile feed the check the mismatches
# the refusals exist to catch.
other_signer=$(printf '%s\n' "$good_display" | sed 's/^TeamIdentifier=ZZZZZZZZZZ$/TeamIdentifier=YYYYYYYYYY/')
if out=$(run_release "$other_signer" "$release_app"); then
	die "a release bundle signed by another team passes the release check"
fi
case $out in
*"the signing team is not the entitlement team"*) ;;
*) die "the other-team signature was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: a signature whose team differs from the entitlement team is refused, as it must be"

other_profile="$work/release-profile-other-team.plist"
write_stub_profile "$other_profile" YYYYYYYYYY YYYYYYYYYY YYYYYYYYYY
if out=$(run_release "$good_display" "$release_app" "$other_profile"); then
	die "an embedded profile of another team passes the release check"
fi
case $out in
*"the embedded profile is for another team"*) ;;
*) die "the other-team profile was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: an embedded profile of another team is refused, as it must be"

test_team_app="$work/release-test-team.app"
cp -R "$app" "$test_team_app"
printf 'not a profile: the stub security decodes whatever the fixture carries\n' \
	> "$test_team_app/Contents/embedded.provisionprofile"
test_groups=""
while IFS= read -r group; do
	test_groups="$test_groups		<string>$group</string>
"
done < <(approver_epoch_groups ABCDE12345)
APPROVER_TEAM=ABCDE12345 APPROVER_GROUPS="$test_groups" awk \
	'{ gsub(/@TEAM@/, ENVIRON["APPROVER_TEAM"]); gsub(/@GROUPS@/, ENVIRON["APPROVER_GROUPS"]); print }' \
	"$here/../app/approver.entitlements.in" > "$work/release-test-team.entitlements"
codesign --force -s - --options runtime --entitlements "$work/release-test-team.entitlements" "$test_team_app" >/dev/null 2>&1
test_profile="$work/release-profile-test-team.plist"
write_stub_profile "$test_profile" ABCDE12345 ABCDE12345 ABCDE12345
test_display=$(printf '%s\n' "$good_display" | sed 's/ZZZZZZZZZZ/ABCDE12345/g')
if out=$(run_release "$test_display" "$test_team_app" "$test_profile"); then
	die "a release bundle signed with the test team passes the release check"
fi
case $out in
*"the release bundle is signed with the test team identifier"*) ;;
*) die "the test-team bundle was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: a release bundle with the test team identifier is refused, as it must be"

echo "check-bundle-test.sh: every control behaved"
