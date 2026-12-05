#!/bin/bash
# The negative controls for check-bundle.sh (review 3, I1 and I2): a check
# that has only ever seen a good bundle proves nothing, so this first
# requires the check to pass the bundle it was given, then re-signs ad-hoc
# copies of it with the defects the check must refuse — get-task-allow among
# the entitlement keys, no hardened runtime, an extra keychain group, the
# application identifier's team prefix and its suffix, a network.client
# switched off, a wrong bundle identifier, a symlink, a Contents/Frameworks
# folder, a renamed executable and a byte changed after signing — and
# requires the release mode to refuse an ad-hoc bundle and the acceptance
# variant to be refused with the probe message (final F3, I-2). It also
# checks epoch.sh against the group rules for epochs 1, 2 and 3 (review 1
# I-3) and the owner build against profiles that grant no group the epoch
# needs (final F3, M-1). Every signature here is ad hoc; nothing here
# touches a certificate, a provisioning profile or a keychain.
#
# The sentinel at the bottom (final F3, I-2): a control script that dies
# early must not read as a pass, so the EXIT trap refuses any stop before
# the final line set finished=true.
set -euo pipefail

[ "$#" -eq 2 ] || { echo "usage: check-bundle-test.sh <ad-hoc app bundle> <acceptance app bundle>" >&2; exit 64; }
app=$1
acceptance=$2
[ -d "$app" ] || { echo "check-bundle-test.sh: $app is not a bundle directory" >&2; exit 1; }
[ -d "$acceptance" ] || { echo "check-bundle-test.sh: $acceptance is not a bundle directory" >&2; exit 1; }

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck disable=SC1091
. "$here/epoch.sh"

work=$(mktemp -d)
finished=false
trap 'rm -rf "$work"; if [ "$finished" != true ]; then echo "check-bundle-test.sh: ended before every control ran" >&2; exit 1; fi' EXIT

die() {
	echo "check-bundle-test.sh: $1" >&2
	exit 1
}

# The control first: the check must pass the bundle it is about to see
# copies of, or every refusal below means nothing.
bash "$here/check-bundle.sh" --adhoc "$app" >/dev/null ||
	die "the good ad-hoc bundle does not pass its own check"

# The acceptance variant must be refused by the ad-hoc check itself (review
# 3, I2; final F3, I-2): the refusal is a control here now, so an early
# exit inside the check cannot read as a pass in either direction.
if out=$(bash "$here/check-bundle.sh" --adhoc "$acceptance" 2>&1); then
	die "the acceptance bundle passed the shape check"
fi
case $out in
*"acceptance probe"*) ;;
*) die "the acceptance bundle was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: the acceptance bundle is refused with the probe message, as it must be"

# epoch.sh: only e1 at epoch 1, eN then eN-1 above it, never two back. The
# scratch Ledger copy travels as an explicit argument (final F3), never an
# environment override.
epoch_groups_for() {
	ledger="$work/Ledger-e$1.swift"
	printf 'public let securityEpoch = %s\n' "$1" > "$ledger"
	approver_epoch_groups ABCDE12345 "$ledger"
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
plant network-client-off \
	"com.apple.security.network.client is not true" \
	"Set :com.apple.security.network.client false"
plant extra-group \
	"the keychain access groups are not exactly this epoch's" \
	"Add :keychain-access-groups: string ABCDE12345.dev.shadow.tailkeeper.approver.extra"
plant app-id-prefix \
	"the application identifier does not pair the team with dev.shadow.tailkeeper.approver" \
	"Set :com.apple.application-identifier ZZZZZZZZZZ.dev.shadow.tailkeeper.approver"
plant app-id-suffix \
	"the application identifier does not pair the team with dev.shadow.tailkeeper.approver" \
	"Set :com.apple.application-identifier ABCDE12345.com.other.app"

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

# The bundle-shape controls with no control of their own until now (final
# F3, I-4): a wrong bundle identifier, a symlink, a Contents/Frameworks
# folder, a renamed executable and a byte changed after signing. Each copy
# is re-signed ad hoc after the change, so the refusal must come from the
# branch the defect names, not from the signature itself.
wrong_identifier_app="$work/wrong-bundle-id.app"
cp -R "$app" "$wrong_identifier_app"
/usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier com.other.bundle" "$wrong_identifier_app/Contents/Info.plist"
codesign --force -s - --options runtime --entitlements "$work/original.plist" "$wrong_identifier_app" >/dev/null 2>&1
if out=$(bash "$here/check-bundle.sh" --adhoc "$wrong_identifier_app" 2>&1); then
	die "the wrong-bundle-identifier plant passed the check"
fi
case $out in
*"the bundle identifier is not dev.shadow.tailkeeper.approver"*) ;;
*) die "the wrong bundle identifier was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: a wrong CFBundleIdentifier is refused, as it must be"

symlink_app="$work/symlink.app"
cp -R "$app" "$symlink_app"
mkdir -p "$symlink_app/Contents/Resources"
# codesign signs only a symlink whose target is a relative path inside the
# bundle, so the link points at a sibling file: the signature verifies, and
# the refusal must come from the check's own symlink branch.
cp "$symlink_app/Contents/Info.plist" "$symlink_app/Contents/Resources/real.plist"
ln -s real.plist "$symlink_app/Contents/Resources/link"
codesign --force -s - --options runtime --entitlements "$work/original.plist" "$symlink_app" >/dev/null 2>&1
if out=$(bash "$here/check-bundle.sh" --adhoc "$symlink_app" 2>&1); then
	die "the symlink plant passed the check"
fi
case $out in
*"the bundle contains a symlink"*) ;;
*) die "the symlink was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: a symlink inside the bundle is refused, as it must be"

frameworks_app="$work/frameworks.app"
cp -R "$app" "$frameworks_app"
mkdir -p "$frameworks_app/Contents/Frameworks"
codesign --force -s - --options runtime --entitlements "$work/original.plist" "$frameworks_app" >/dev/null 2>&1
if out=$(bash "$here/check-bundle.sh" --adhoc "$frameworks_app" 2>&1); then
	die "the Contents/Frameworks plant passed the check"
fi
case $out in
*"the bundle has Contents/Frameworks"*) ;;
*) die "the Contents/Frameworks folder was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: a Contents/Frameworks folder is refused, as it must be"

renamed_app="$work/renamed-executable.app"
cp -R "$app" "$renamed_app"
mv "$renamed_app/Contents/MacOS/approver" "$renamed_app/Contents/MacOS/other"
/usr/libexec/PlistBuddy -c "Set :CFBundleExecutable other" "$renamed_app/Contents/Info.plist"
codesign --force -s - --options runtime --entitlements "$work/original.plist" "$renamed_app" >/dev/null 2>&1
if out=$(bash "$here/check-bundle.sh" --adhoc "$renamed_app" 2>&1); then
	die "the renamed-executable plant passed the check"
fi
case $out in
*"the executable is not Contents/MacOS/approver"*) ;;
*) die "the renamed executable was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: a renamed executable is refused, as it must be"

byte_changed_app="$work/byte-changed.app"
cp -R "$app" "$byte_changed_app"
printf 'X' | dd of="$byte_changed_app/Contents/MacOS/approver" bs=1 seek=4096 conv=notrunc 2>/dev/null
if out=$(bash "$here/check-bundle.sh" --adhoc "$byte_changed_app" 2>&1); then
	die "the byte-changed plant passed the check"
fi
case $out in
*"the signature does not verify"*) ;;
*) die "the byte changed after signing was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: a byte changed after signing is refused, as it must be"

# Plant S6b (re-check G): a resource fork added to the signed executable after
# signing passes non-strict `codesign --verify` and fails only `--strict`.
sideband_app="$work/sideband-detritus.app"
cp -R "$app" "$sideband_app"
xattr -w com.apple.ResourceFork stray "$sideband_app/Contents/MacOS/approver"
/usr/bin/codesign --verify "$sideband_app" >/dev/null 2>&1 ||
	die "the sideband control does not pass non-strict codesign --verify"
if out=$(bash "$here/check-bundle.sh" --adhoc "$sideband_app" 2>&1); then
	die "the sideband-detritus plant passed the check (codesign --verify ran without --strict)"
fi
case $out in
*"the signature does not verify"*) ;;
*) die "the sideband-detritus plant was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: a bundle passing only non-strict codesign --verify is refused, as it must be"

# The owner's build against a stub toolchain (review 4, D-C2): no
# certificate, no real profile, no real swift — stubs stand in, and
# build-app.sh must read the profile's entitlement keys the way Apple
# writes them, refuse a profile of another team, and refuse a profile that
# grants no group the epoch needs (final F3, M-1). The stub swift copies
# the ad-hoc bundle's binary, so the rendered entitlements can be read back
# from the stub-signed bundle.
write_stub_profile() { # write_stub_profile <file> <team> <app-id team> <groups, one per line> [app-id suffix]
	local groups_line app_suffix=${5:-dev.shadow.tailkeeper.approver}
	# The groups argument is split on purpose: one line per group name, and
	# group names carry no spaces.
	# shellcheck disable=SC2086
	groups_line=$(printf '		<string>%s</string>\n' $4)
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
		<string>$3.$app_suffix</string>
		<key>com.apple.developer.team-identifier</key>
		<string>$2</string>
		<key>keychain-access-groups</key>
		<array>
$groups_line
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
good_groups="ABCDE12345.dev.shadow.tailkeeper.approver.e1"
write_stub_profile "$good_profile" ABCDE12345 ABCDE12345 "$good_groups"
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
write_stub_profile "$wrong_identifier" ABCDE12345 ZZZZZZZZZZ "$good_groups"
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
write_stub_profile "$other_groups" ABCDE12345 ABCDE12345 "ZZZZZZZZZZ.dev.shadow.tailkeeper.approver.e1"
if out=$(PATH="$stub_bin:$PATH" APPROVER_PROFILE="$other_groups" STUB_SECURITY_PROFILE="$other_groups" \
	bash "$here/build-app.sh" --out "$work/stubout3" 2>&1); then
	die "the owner build accepted a profile whose keychain groups belong to another team"
fi
case $out in
*"grants no keychain access group under the team"*) ;;
*) die "the other-team groups were refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: the owner build refuses keychain groups of another team"

unrelated_group="$work/profile-unrelated-group.plist"
write_stub_profile "$unrelated_group" ABCDE12345 ABCDE12345 "ABCDE12345.com.other.app"
if out=$(PATH="$stub_bin:$PATH" APPROVER_PROFILE="$unrelated_group" STUB_SECURITY_PROFILE="$unrelated_group" \
	bash "$here/build-app.sh" --out "$work/stubout4" 2>&1); then
	die "the owner build accepted a profile granting no group the epoch needs"
fi
case $out in
*"the profile does not grant every keychain access group this epoch needs"*) ;;
*) die "the unrelated group was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: the owner build refuses a profile granting no group the epoch needs"

# Whole-entry group match (re-check G minor): e10 contains e1 as a substring
# and must not satisfy epoch 1's e1 requirement.
superstring_group="$work/profile-superstring-group.plist"
write_stub_profile "$superstring_group" ABCDE12345 ABCDE12345 "ABCDE12345.dev.shadow.tailkeeper.approver.e10"
if out=$(PATH="$stub_bin:$PATH" APPROVER_PROFILE="$superstring_group" STUB_SECURITY_PROFILE="$superstring_group" \
	bash "$here/build-app.sh" --out "$work/stubout5" 2>&1); then
	die "the owner build matched e1 as a substring of e10"
fi
case $out in
*"the profile does not grant every keychain access group this epoch needs"*) ;;
*) die "the superstring group was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: the owner build compares keychain groups as whole entries, not substrings"

# Unparsable Ledger epoch line (re-check G, VIGIL CODE-002): a typed or zero
# securityEpoch line must fail epoch.sh and stop build-app.sh instead of
# signing an empty group string.
bad_pkg="$work/bad-epoch-pkg/macos/Approver"
mkdir -p "$bad_pkg/scripts" "$bad_pkg/app" "$bad_pkg/Sources/ApproverCore"
cp "$here/build-app.sh" "$here/epoch.sh" "$bad_pkg/scripts/"
cp "$here/../app/Info.plist" "$here/../app/approver.entitlements.in" "$bad_pkg/app/"
printf 'public let securityEpoch: Int = 1\n' > "$bad_pkg/Sources/ApproverCore/Ledger.swift"
if approver_epoch_groups ABCDE12345 "$bad_pkg/Sources/ApproverCore/Ledger.swift" >/dev/null 2>&1; then
	die "epoch.sh accepted a typed securityEpoch line"
fi
if out=$(PATH="$stub_bin:$PATH" bash "$bad_pkg/scripts/build-app.sh" --adhoc --out "$work/bad-epoch-out" 2>&1); then
	die "build-app.sh succeeded with an unparsable Ledger securityEpoch line"
fi
case $out in
*"no public let securityEpoch line in the Ledger"*) ;;
*) die "the unparsable Ledger line failed for the wrong reason: $out" ;;
esac
[ ! -e "$work/bad-epoch-out/tailkeeper Approver.app" ] ||
	die "build-app.sh left a bundle behind after a failed epoch read"
zero_ledger="$work/Ledger-e0.swift"
printf 'public let securityEpoch = 0\n' > "$zero_ledger"
if approver_epoch_groups ABCDE12345 "$zero_ledger" >/dev/null 2>&1; then
	die "epoch.sh accepted epoch 0"
fi
echo "check-bundle-test.sh: an unparsable or non-positive Ledger epoch stops the build"

# The release-mode branches with a faked codesign display (review 4, N-3,
# plants W8 and W9): the release check needs a Developer ID signature and a
# real profile, neither of which may appear here, so the fixture's display
# comes from a stub codesign -dvv and the profile decode from a stub
# security, while the strict verify, the entitlements and the file list stay
# real. The fixture carries a made-up team, because the release mode
# refuses the test team by name.
release_bin="$work/releasebin"
mkdir -p "$release_bin"
cat > "$release_bin/codesign" <<'STUB'
#!/bin/bash
# Stub codesign for the release-mode controls: -dvv prints the canned
# display, --verify --strict -R=<req> checks the Developer ID requirement
# string (or simulates a requirement failure when STUB_CODESIGN_REQ_FAIL=1)
# before running strict verify on the bundle, and everything else passes
# through to the real codesign.
set -euo pipefail
# Like the real codesign, a single -v leaves out the Authority= lines; only
# -dvv prints them, so a check that asks for too little detail fails here too.
if [ "${1:-}" = "-dvv" ]; then
	printf '%s\n' "$STUB_CODESIGN_DISPLAY" >&2
	exit 0
fi
if [ "${1:-}" = "-dv" ] || { [ "${1:-}" = "-d" ] && [ "${2:-}" = "-v" ]; }; then
	printf '%s\n' "$STUB_CODESIGN_DISPLAY" | grep -v '^Authority=' >&2 || true
	exit 0
fi
req=""
has_verify=false
has_strict=false
target=""
for arg in "$@"; do
	case $arg in
	-R=*) req=${arg#-R=} ;;
	--verify) has_verify=true ;;
	--strict) has_strict=true ;;
	*) target=$arg ;;
	esac
done
if [ -n "$req" ]; then
	$has_verify && $has_strict || { echo "stub codesign: -R= without --verify --strict" >&2; exit 64; }
	if [ -n "${STUB_CODESIGN_REQ_SEEN:-}" ]; then
		printf 'checked\n' >> "$STUB_CODESIGN_REQ_SEEN"
	fi
	if [ "${STUB_CODESIGN_REQ_FAIL:-0}" = "1" ]; then
		echo "$target: test-requirement: code failed to satisfy specified code requirement(s)" >&2
		exit 1
	fi
	stub_team=$(printf '%s\n' "$STUB_CODESIGN_DISPLAY" | sed -n 's/^TeamIdentifier=//p')
	want_req="anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"$stub_team\" and identifier \"dev.shadow.tailkeeper.approver\""
	[ "$req" = "$want_req" ] || { echo "$target: test-requirement: code failed to satisfy specified code requirement(s)" >&2; exit 1; }
	exec /usr/bin/codesign --verify --strict "$target"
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
release_groups=$(approver_epoch_groups "$release_team")
release_group_lines=""
while IFS= read -r group; do
	release_group_lines="$release_group_lines		<string>$group</string>
"
done <<< "$release_groups"
APPROVER_TEAM="$release_team" APPROVER_GROUPS="$release_group_lines" awk \
	'{ gsub(/@TEAM@/, ENVIRON["APPROVER_TEAM"]); gsub(/@GROUPS@/, ENVIRON["APPROVER_GROUPS"]); print }' \
	"$here/../app/approver.entitlements.in" > "$release_ents"
codesign --force -s - --options runtime --entitlements "$release_ents" "$release_app" >/dev/null 2>&1
release_profile="$work/release-profile.plist"
write_stub_profile "$release_profile" "$release_team" "$release_team" "ZZZZZZZZZZ.dev.shadow.tailkeeper.approver.e1"
good_display=$(cat <<DISPLAY
Executable=$release_app/Contents/MacOS/approver
Identifier=dev.shadow.tailkeeper.approver
Format=Mach-O universal (2 architectures)
CodeDirectory v=20500 size=4096 flags=0x10000(runtime)
Authority=Developer ID Application: Fixture (ZZZZZZZZZZ)
TeamIdentifier=ZZZZZZZZZZ
DISPLAY
)
req_seen="$work/release-req-seen"
run_release() { # run_release <display> <app> [profile] [req_fail]: the release check under the stub display, with the fixture's own stub-decoded profile unless a control hands over another
	local profile=${3:-$release_profile}
	local req_fail=${4:-0}
	PATH="$release_bin:$PATH" STUB_CODESIGN_DISPLAY="$1" STUB_SECURITY_PROFILE="$profile" \
		STUB_CODESIGN_REQ_SEEN="$req_seen" STUB_CODESIGN_REQ_FAIL="$req_fail" \
		bash "$here/check-bundle.sh" --release "$2" 2>&1
}
rm -f "$req_seen"
if ! out=$(run_release "$good_display" "$release_app"); then
	die "a release-shaped fixture with a Developer ID display does not pass the release check: $out"
fi
[ -s "$req_seen" ] || die "the release check never verified the Developer ID requirement with codesign -R="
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
write_stub_profile "$other_profile" YYYYYYYYYY YYYYYYYYYY "YYYYYYYYYY.dev.shadow.tailkeeper.approver.e1"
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
test_groups=$(approver_epoch_groups ABCDE12345)
test_group_lines=""
while IFS= read -r group; do
	test_group_lines="$test_group_lines		<string>$group</string>
"
done <<< "$test_groups"
APPROVER_TEAM=ABCDE12345 APPROVER_GROUPS="$test_group_lines" awk \
	'{ gsub(/@TEAM@/, ENVIRON["APPROVER_TEAM"]); gsub(/@GROUPS@/, ENVIRON["APPROVER_GROUPS"]); print }' \
	"$here/../app/approver.entitlements.in" > "$work/release-test-team.entitlements"
codesign --force -s - --options runtime --entitlements "$work/release-test-team.entitlements" "$test_team_app" >/dev/null 2>&1
test_profile="$work/release-profile-test-team.plist"
write_stub_profile "$test_profile" ABCDE12345 ABCDE12345 "$good_groups"
test_display=$(printf '%s\n' "$good_display" | sed 's/ZZZZZZZZZZ/ABCDE12345/g')
if out=$(run_release "$test_display" "$test_team_app" "$test_profile"); then
	die "a release bundle signed with the test team passes the release check"
fi
case $out in
*"the release bundle is signed with the test team identifier"*) ;;
*) die "the test-team bundle was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: a release bundle with the test team identifier is refused, as it must be"

# Agy review M-1: the release check must also verify the embedded profile's
# application identifier and keychain access groups (accepting the team
# wildcard a real Developer ID profile grants, refusing another App ID of the
# same team, and refusing groups that omit the epoch's) and must verify the
# Developer ID designated requirement with `codesign --verify --strict -R=...`.
wildcard_profile="$work/release-profile-wildcard.plist"
write_stub_profile "$wildcard_profile" "$release_team" "$release_team" "ZZZZZZZZZZ.*"
if ! out=$(run_release "$good_display" "$release_app" "$wildcard_profile"); then
	die "a release profile granting the team wildcard does not pass the release check: $out"
fi
echo "check-bundle-test.sh: a release profile granting the team wildcard passes, as it must"

other_app_profile="$work/release-profile-other-app.plist"
write_stub_profile "$other_app_profile" "$release_team" "$release_team" "ZZZZZZZZZZ.*" "com.other.app"
if out=$(run_release "$good_display" "$release_app" "$other_app_profile"); then
	die "an embedded profile for another App ID of the same team passes the release check"
fi
case $out in
*"the embedded profile's application identifier is not the helper's"*) ;;
*) die "the other-app-id profile was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: an embedded profile for another App ID of the same team is refused, as it must be"

missing_group_profile="$work/release-profile-missing-group.plist"
write_stub_profile "$missing_group_profile" "$release_team" "$release_team" "ZZZZZZZZZZ.com.other.app"
if out=$(run_release "$good_display" "$release_app" "$missing_group_profile"); then
	die "an embedded profile omitting the epoch's keychain group passes the release check"
fi
case $out in
*"the embedded profile does not grant every keychain access group this epoch needs"*) ;;
*) die "the missing-group profile was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: an embedded profile omitting the epoch's keychain group is refused, as it must be"

if out=$(run_release "$good_display" "$release_app" "$release_profile" 1); then
	die "a release bundle failing the Developer ID requirement passes the release check"
fi
case $out in
*"the release signature does not satisfy the Developer ID requirement"*) ;;
*) die "the requirement-failure bundle was refused for the wrong reason: $out" ;;
esac
echo "check-bundle-test.sh: a release bundle failing the Developer ID requirement is refused, as it must be"

finished=true
echo "check-bundle-test.sh: every control behaved"
