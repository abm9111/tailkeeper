#!/bin/bash
# Notarises and staples a built tailkeeper Approver.app (ruling B11). The
# owner's step: it needs the notary keychain profile named by
# APPROVER_NOTARY_PROFILE, made once with `xcrun notarytool
# store-credentials`. The zip is only the submission container; the Team ID,
# the profile's contents and every credential stay unprinted.
set -euo pipefail

[ "$#" -eq 1 ] || { echo "usage: notarize.sh <app>" >&2; exit 64; }
app=$1
[ -d "$app" ] || { echo "notarize.sh: $app is not a bundle directory" >&2; exit 1; }
: "${APPROVER_NOTARY_PROFILE:?notarize.sh: set APPROVER_NOTARY_PROFILE to the notary keychain profile}"

# The release check runs before anything leaves for the notary (review 3,
# I1): a bundle that fails the shape check must never be submitted.
here=$(cd "$(dirname "$0")" && pwd)
bash "$here/check-bundle.sh" --release "$app"

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
zip_path="$dir/approver.zip"
ditto -c -k --keepParent "$app" "$zip_path"
xcrun notarytool submit "$zip_path" --keychain-profile "$APPROVER_NOTARY_PROFILE" --wait
rm -f "$zip_path"
xcrun stapler staple "$app"
spctl --assess --type execute "$app"
echo "notarize.sh: stapled $app"
