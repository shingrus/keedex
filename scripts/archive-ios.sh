#!/usr/bin/env bash
# Archives the iOS app (ios/Keedex.xcodeproj) and exports it for App Store Connect (TestFlight). By
# default the result is an .ipa on this Mac; with --upload it is SENT TO APPLE instead. Either way
# the app is SIGNED with Xcode's automatic signing, which may talk to Apple and make or change
# certificates, identifiers and profiles of the team (-allowProvisioningUpdates).
#
#   KEEDEX_IOS_TEAM=TEAMID scripts/archive-ios.sh                        an .ipa, nothing uploaded
#   KEEDEX_IOS_TEAM=TEAMID KEEDEX_IOS_BUILD=2 scripts/archive-ios.sh --upload
#
# Environment:
#   KEEDEX_IOS_TEAM    the Apple Developer team id (ten letters and digits). Required. It is never
#                      kept in the repository.
#   KEEDEX_IOS_BUILD   the build number (CFBundleVersion). Default 1. App Store Connect refuses a
#                      number it has already had for the same version: raise it for every upload.
#   The version itself is the Xcode project's MARKETING_VERSION.
#
# Output, under dist/ios/ (git-ignored), replaced by every run:
#   Keedex.xcarchive   the archive
#   export/            the .ipa (without --upload)
#
# What it does: scripts/build-ios.sh (the Rust library and the bindings), `xcodebuild archive` for
# a device in Release, then `xcodebuild -exportArchive` with an ExportOptions.plist written to a
# temporary folder. It needs what build-ios.sh needs, and an Xcode signed in to the team.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

out="$root/dist/ios"
archive="$out/Keedex.xcarchive"

die() { echo "archive-ios: $*" >&2; exit 1; }

destination=export
while (($#)); do
    case "$1" in
        --upload) destination=upload ;;
        *) die "unknown argument: $1 (the only one is --upload)" ;;
    esac
    shift
done

[[ "$(uname -s)" == "Darwin" ]] || die "this builds for iOS and must run on macOS"
team="${KEEDEX_IOS_TEAM:-}"
[[ -n "$team" ]] || die "KEEDEX_IOS_TEAM is not set: give the Apple Developer team id to sign with"
[[ "$team" =~ ^[A-Z0-9]{10}$ ]] || die "KEEDEX_IOS_TEAM is not a team id (ten letters and digits)"
build="${KEEDEX_IOS_BUILD:-1}"
[[ "$build" =~ ^[1-9][0-9]*$ ]] || die "KEEDEX_IOS_BUILD must be a positive whole number"
command -v xcodebuild >/dev/null || die "xcodebuild not found"

"$root/scripts/build-ios.sh"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

rm -rf "$out"
mkdir -p "$out"

xcodebuild archive \
    -project ios/Keedex.xcodeproj -scheme Keedex -configuration Release \
    -destination 'generic/platform=iOS' \
    -archivePath "$archive" \
    -allowProvisioningUpdates \
    DEVELOPMENT_TEAM="$team" CURRENT_PROJECT_VERSION="$build"

options="$work/ExportOptions.plist"
cat >"$options" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key>
    <string>app-store-connect</string>
    <key>destination</key>
    <string>$destination</string>
    <key>teamID</key>
    <string>$team</string>
    <key>signingStyle</key>
    <string>automatic</string>
    <key>manageAppVersionAndBuildNumber</key>
    <false/>
</dict>
</plist>
PLIST

xcodebuild -exportArchive \
    -archivePath "$archive" \
    -exportOptionsPlist "$options" \
    -exportPath "$out/export" \
    -allowProvisioningUpdates

if [[ "$destination" == upload ]]; then
    echo "archive-ios: build $build sent to App Store Connect"
else
    echo "archive-ios: build $build exported to $out/export"
fi
