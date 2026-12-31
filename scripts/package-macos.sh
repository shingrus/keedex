#!/usr/bin/env bash
# Builds the macOS app bundle and a .dmg of the desktop app. By default the build is local: the app
# is only ad-hoc signed, for running on your own Mac, and NOTHING is sent anywhere. With
# KEEDEX_SIGN_IDENTITY it is signed with a Developer ID; with KEEDEX_NOTARY_PROFILE as well, the app
# and the dmg are SENT TO APPLE'S NOTARY SERVICE, and the tickets are stapled. With
# KEEDEX_APP_STORE_PROFILE it makes a signed .pkg for the Mac App Store instead (not uploaded).
#
#   scripts/package-macos.sh                                  ad-hoc signed, nothing leaves the Mac
#   KEEDEX_SIGN_IDENTITY="Developer ID Application: Name (TEAMID)" \
#       scripts/package-macos.sh                              Developer ID signed, not notarized
#   KEEDEX_SIGN_IDENTITY="Developer ID Application: Name (TEAMID)" KEEDEX_NOTARY_PROFILE=keedex \
#       scripts/package-macos.sh                              signed, notarized and stapled
#   KEEDEX_APP_STORE_PROFILE=~/path/to/Keedex_App_Store.provisionprofile \
#       scripts/package-macos.sh                              Mac App Store .pkg
#
# Environment:
#   KEEDEX_SIGN_IDENTITY   a Developer ID Application identity, by name or SHA-1 hash (see
#                          `security find-identity -v -p codesigning`); any other kind of identity is
#                          refused. Unset: ad-hoc signature.
#   KEEDEX_NOTARY_PROFILE  a keychain profile made once with `xcrun notarytool store-credentials`.
#                          Only allowed together with KEEDEX_SIGN_IDENTITY. Unset: no notarization.
#   KEEDEX_NOTARY_TIMEOUT  how long to wait for Apple, per submission: seconds, or a number with s, m
#                          or h (notarytool's --timeout). Default 1h.
#   KEEDEX_ENTITLEMENTS    an entitlements file to sign the app with (the sandboxed build, see
#                          docs/packaging.md). Unset: none.
#   KEEDEX_APP_STORE_PROFILE  a Mac App Store provisioning profile for app.keedex.desktop. Selects
#                          the App Store mode; the three signing variables above must be unset (it
#                          uses app-store.entitlements). Needs an "Apple Distribution" identity whose
#                          certificate is in the profile, a Mac installer distribution identity (both
#                          of team 37FL6WYKC4), both Mac Rust targets (the build is universal) and a
#                          crate version of three numbers.
#   The settings are checked before the build starts: the identity must be a valid Developer ID
#   Application one, codesign must be able to use its key and reach Apple's timestamp server (a
#   probe signature of a copy of /usr/bin/true), and the notary profile must work.
#
# Output, under dist/ (git-ignored):
#   dist/Keedex.app                         the bundle (the app and keedex-browser-host, the
#                                           browser integration's helper; App Store mode leaves
#                                           the helper out)
#   dist/Keedex-<version>-<arch>.dmg        compressed disk image: Keedex.app + a link to /Applications
#   dist/Keedex-<version>-<arch>.pkg        App Store mode only, instead of the dmg
#
# What it does:
#   1. cargo build --profile dist -p keedex-desktop (default features: no `selftest` hooks).
#      Host architecture only, unless rustup has BOTH aarch64-apple-darwin and x86_64-apple-darwin
#      installed: then both are built and joined with lipo into a universal binary. It never
#      installs a target. The prebuilt Skia archive each build links is first checked against a
#      pinned SHA-256 by scripts/verify-skia.sh, and the build uses that verified file. The
#      build then stops if Skia would be built from source (`--features pinned-skia`), and the
#      script fails if the build script's own output does not say that it took the verified file.
#      keedex-browser-host is built the same way (same profile and targets, lipo'd like the app),
#      without Skia, which it does not use.
#   2. Assembles dist/Keedex.app: the binary and the helper beside it in Contents/MacOS, Info.plist
#      (the version comes from the crate, the minimum macOS version from the built binaries), Keedex.icns (committed, see
#      crates/desktop/packaging/macos/make-icon.sh) and the LICENSE.
#   3. Signs it, inside out: first the helper (identifier app.keedex.desktop.browser-host), then
#      the bundle, never with `--deep` (it would sign the helper again, under another name).
#      Without an identity: ad hoc (`codesign -s -`), which is what lets it run on Apple Silicon;
#      Gatekeeper still rejects it as unnotarized (see docs/packaging.md). With an identity:
#      Developer ID, hardened runtime (`--options runtime`, no entitlements: neither program needs
#      any), secure timestamp. Then checks both signatures, including that the authority is a
#      Developer ID Application one.
#   3. Signs it. Without an identity: ad hoc (`codesign -s -`), which is what lets it run on Apple
#      Silicon; Gatekeeper still rejects it as unnotarized (see docs/packaging.md). With an
#      identity: Developer ID, hardened runtime (`--options runtime`, no entitlements unless
#      KEEDEX_ENTITLEMENTS), secure timestamp, no `--deep` (one executable, nothing nested). Then checks the
#      signature, including that the authority is a Developer ID Application one.
#   4. With a notary profile: zips the app, submits it to Apple and waits (up to the timeout); on
#      Invalid or Rejected prints Apple's log and stops; if the wait ran out ("In Progress") it
#      stops with the submission id and says how to follow it (the script has no resume step, a
#      rerun submits again). On Accepted: staples the ticket to the app, BEFORE the app is
#      copied into the dmg, so a copy dragged out of the dmg opens offline.
#   5. Builds the dmg with hdiutil. With an identity: signs the dmg (identifier
#      app.keedex.desktop.dmg); with a notary profile: submits it, staples it and validates it.
#   6. With an identity: Gatekeeper checks (spctl) of the app and the dmg; a failure stops the
#      script when notarized, and is only shown when not (rejection is expected then).
#   7. Prints the dmg's path, size and SHA-256, and how the build was signed.
#   With KEEDEX_APP_STORE_PROFILE there is no helper (the sandboxed app cannot set browsers up, and
#   the App Store takes no nested program without the sandbox), and steps 3 to 7 are instead: put the profile into the bundle as
#   Contents/embedded.provisionprofile, sign with Apple Distribution (hardened runtime, the sandbox
#   entitlements plus the application and team identifiers), check the signature, build the .pkg
#   with productbuild, sign it with the installer identity and check it. No dmg, no notarization,
#   no spctl (Gatekeeper rejects these signatures by design), and nothing is uploaded.
#
# Needs only cargo (rustup's, for the target check) and what macOS and Xcode's command line tools
# ship: lipo, vtool, plutil, codesign, spctl, hdiutil, shasum, ditto, curl, and for the signed build
# security, xcrun (notarytool, stapler); for the App Store mode security, productbuild, pkgutil and
# PlistBuddy. Works offline when cargo's cache has the dependencies and
# dist/skia-binaries/ already holds the verified Skia archive (not when notarizing).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# A relative profile path means relative to the caller's folder, not the repository root.
if [[ -n "${KEEDEX_APP_STORE_PROFILE:-}" && "$KEEDEX_APP_STORE_PROFILE" != /* ]]; then
    KEEDEX_APP_STORE_PROFILE="$PWD/$KEEDEX_APP_STORE_PROFILE"
fi
cd "$root"

mac_dir="$root/crates/desktop/packaging/macos"
dist="$root/dist"
app="$dist/Keedex.app"
name="Keedex"
bundle_id="app.keedex.desktop"
#   3. Signs it, inside out: first the helper (identifier app.keedex.desktop.browser-host), then
#      the bundle, never with `--deep` (it would sign the helper again, under another name).
#      Without an identity: ad hoc (`codesign -s -`), which is what lets it run on Apple Silicon;
#      Gatekeeper still rejects it as unnotarized (see docs/packaging.md). With an identity:
#      Developer ID, hardened runtime (`--options runtime`; no entitlements, except those
#      KEEDEX_ENTITLEMENTS names for the app), secure timestamp. Then checks both signatures,
#      including that the authority is a Developer ID Application one.
copyright_year="2026"

die() { echo "package-macos: $*" >&2; exit 1; }

[[ "$(uname -s)" == "Darwin" ]] || die "this builds a macOS app and must run on macOS"
for tool in cargo rustc lipo nm vtool plutil codesign hdiutil shasum ditto; do
    command -v "$tool" >/dev/null || die "$tool not found"
done
[[ -f "$mac_dir/Keedex.icns" ]] || die "$mac_dir/Keedex.icns is missing (run make-icon.sh there)"

# Everything temporary lives here and goes away with the script, whatever way it ends.
work="$(mktemp -d "${TMPDIR:-/tmp}/keedex-package.XXXXXX")"
trap 'rm -rf "$work"' EXIT

# Signing and notarization settings, checked before the long build so a mistake costs nothing.
app_store_profile="${KEEDEX_APP_STORE_PROFILE:-}"
sign_identity="${KEEDEX_SIGN_IDENTITY:-}"
notary_profile="${KEEDEX_NOTARY_PROFILE:-}"
notary_timeout="${KEEDEX_NOTARY_TIMEOUT:-1h}"

# team_identities KIND NAME-REGEX LIST: the SHA-1 hashes of the identities of $team_id whose name
# matches, one per line; stops when there is none.
team_identities() {
    local kind="$1" matching
    matching="$(grep -E "\"($2): .*\($team_id\)\"" <<<"$3" || true)"
    [[ -n "$matching" ]] \
        || die "no valid $kind identity of team $team_id in the keychains: create the certificate in the Apple Developer account and add it with its private key"
    awk '{ print $2 }' <<<"$matching"
}
if [[ -n "$app_store_profile" ]]; then
    for var in KEEDEX_SIGN_IDENTITY KEEDEX_NOTARY_PROFILE KEEDEX_ENTITLEMENTS; do
        [[ -z "${!var:-}" ]] || die "KEEDEX_APP_STORE_PROFILE cannot be used with $var: unset $var"
    done
    for tool in security productbuild pkgbuild pkgutil base64 /usr/libexec/PlistBuddy; do
        command -v "$tool" >/dev/null || die "$tool not found (needed for an App Store build)"
    done
    [[ -f "$app_store_profile" && -r "$app_store_profile" ]] \
        || die "KEEDEX_APP_STORE_PROFILE: cannot read the file '$app_store_profile': give the path of the downloaded .provisionprofile"
    security cms -D -i "$app_store_profile" -o "$work/profile.plist" >/dev/null 2>&1 \
        || die "cannot decode '$app_store_profile': it is not a provisioning profile, download it again"
    found_id="$(/usr/libexec/PlistBuddy -c 'Print :Entitlements:com.apple.application-identifier' "$work/profile.plist" 2>/dev/null || true)"
    [[ "$found_id" == "$app_identifier" ]] \
        || die "the profile is for '${found_id:-no application identifier}', not '$app_identifier': give the Mac App Store profile of $bundle_id"
    # Development profiles list devices, Developer ID ones provision all of them; App Store ones neither.
    for key in ProvisionedDevices ProvisionsAllDevices; do
        ! /usr/libexec/PlistBuddy -c "Print :$key" "$work/profile.plist" >/dev/null 2>&1 \
            || die "the profile has $key, so it is not an App Store profile: make a Mac App Store distribution profile"
    done
    # Both are ISO 8601 UTC (2027-12-28T20:26:58Z), so they compare as text.
    expires="$(plutil -extract ExpirationDate raw -o - "$work/profile.plist")" || die "the profile has no ExpirationDate"
    now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    [[ "$expires" > "$now" ]] || die "the profile expired on $expires: make and download a new one"

    # The app must be signed with a certificate the profile holds (DER data, base64 from plutil).
    certificates="$(plutil -extract DeveloperCertificates raw -o - "$work/profile.plist")" \
        || die "the profile has no DeveloperCertificates"
    profile_hashes=""
    for ((i = 0; i < certificates; i++)); do
        der="$(plutil -extract "DeveloperCertificates.$i" raw -o - "$work/profile.plist")"
        profile_hashes+="$(base64 -D <<<"$der" | shasum -a 1 | awk '{ print toupper($1) }')"$'\n'
    done
    identities="$(security find-identity -v -p codesigning)" || die "security find-identity failed"
    hashes="$(team_identities 'Apple Distribution' 'Apple Distribution' "$identities")"
    app_identity=""
    for hash in $hashes; do
        if grep -qx "$hash" <<<"$profile_hashes"; then
            app_identity="$hash"
            break
        fi
    done
    [[ -n "$app_identity" ]] \
        || die "no Apple Distribution identity of team $team_id in the keychains has its certificate in the profile: add that certificate to the profile in the Apple Developer account and download it again"
    # Installer identities are not listed under the codesigning policy. Any valid one will do: the
    # first is taken.
    identities="$(security find-identity -v)" || die "security find-identity failed"
    hashes="$(team_identities 'Mac Installer Distribution' '3rd Party Mac Developer Installer|Mac Installer Distribution' "$identities")"
    installer_identity="${hashes%%$'\n'*}"
    cp /usr/bin/true "$work/probe"
    if ! probe_out="$(codesign --force --options runtime --timestamp -s "$app_identity" "$work/probe" 2>&1)"; then
        echo "$probe_out" >&2
        die "codesign cannot sign with the Apple Distribution identity: the keychain may be locked (for example over SSH) or Apple's timestamp service is unreachable (codesign's message is above)"
    fi
    mkdir "$work/empty"
    if ! probe_out="$(pkgbuild --root "$work/empty" --identifier app.keedex.probe --install-location /tmp --sign "$installer_identity" "$work/probe.pkg" 2>&1)"; then
        echo "$probe_out" >&2
        die "pkgbuild cannot sign with the installer identity: the keychain may be locked (for example over SSH) or Apple's timestamp service is unreachable (pkgbuild's message is above)"
    fi
fi
if [[ -n "$notary_profile" && -z "$sign_identity" ]]; then
    die "KEEDEX_NOTARY_PROFILE needs KEEDEX_SIGN_IDENTITY: Apple only notarizes Developer ID signed code"
fi
if [[ -n "$sign_identity" ]]; then
    for tool in security xcrun; do
        command -v "$tool" >/dev/null || die "$tool not found (needed for a signed build)"
    done
    # Captured first and searched with here-strings: no pipe into `grep -q`, which would end the
    # writer with SIGPIPE and fail under pipefail.
    identities="$(security find-identity -v -p codesigning)" || die "security find-identity failed"
    matching="$(grep -F -- "$sign_identity" <<<"$identities" || true)"
    [[ -n "$matching" ]] \
        || die "no valid code signing identity matching '$sign_identity' in the keychains (see: security find-identity -v -p codesigning)"
    # The value may be a name or a hash, so the matching line is what is checked, not the value.
    grep -qF '"Developer ID Application:' <<<"$matching" \
        || die "'$sign_identity' is not a Developer ID Application identity (only that kind can be notarized and opens on other Macs); the match was: $matching"
    # Can codesign use the key (a locked keychain, for one, makes it fail, as over SSH) and reach
    # Apple's timestamp server? Better to learn it now than after the cargo build.
    cp /usr/bin/true "$work/probe"
    if ! probe_out="$(codesign --force --options runtime --timestamp -s "$sign_identity" "$work/probe" 2>&1)"; then
        echo "$probe_out" >&2
        die "codesign cannot sign with '$sign_identity': the keychain may be locked (for example over SSH) or Apple's timestamp service is unreachable (codesign's message is above)"
    fi
fi
if [[ -n "$notary_profile" ]]; then
    xcrun --find notarytool >/dev/null 2>&1 || die "xcrun notarytool not found (install Xcode or its command line tools)"
    xcrun --find stapler >/dev/null 2>&1 || die "xcrun stapler not found (install Xcode or its command line tools)"
    # `history` asks Apple's service with the stored credentials, so this also proves they work.
    if ! history_out="$(xcrun notarytool history --keychain-profile "$notary_profile" 2>&1)"; then
        echo "$history_out" >&2
        die "the notarytool keychain profile '$notary_profile' does not work (create it once with: xcrun notarytool store-credentials $notary_profile --apple-id <id> --team-id <team>)"
    fi
fi
entitlements=()
if [[ -n "${KEEDEX_ENTITLEMENTS:-}" ]]; then
    [[ -f "$KEEDEX_ENTITLEMENTS" ]] || die "KEEDEX_ENTITLEMENTS: no file '$KEEDEX_ENTITLEMENTS'"
    entitlements=(--entitlements "$KEEDEX_ENTITLEMENTS")
fi
if [[ -z "$sign_identity" ]]; then
    sign_mode="ad-hoc"
elif [[ -z "$notary_profile" ]]; then
    sign_mode="Developer ID, not notarized"
else
    sign_mode="Developer ID, notarized and stapled"
fi

# notarize FILE: sends FILE to Apple's notary service and waits, at most $notary_timeout. Returns only
# if it was Accepted. If the wait ran out (status "In Progress", which is not a failure) it stops
# with the submission id and how to follow it; on any other status it prints Apple's log (when there
# is a submission id) and stops.
notarize() {
    local file="$1" out="" rc=0 id="" status=""
    echo "==> notarytool submit $(basename "$file") (waits for Apple, usually a few minutes)"
    out="$(xcrun notarytool submit "$file" --keychain-profile "$notary_profile" --wait --timeout "$notary_timeout" --output-format json)" || rc=$?
    id="$(plutil -extract id raw -o - - <<<"$out" 2>/dev/null || true)"
    status="$(plutil -extract status raw -o - - <<<"$out" 2>/dev/null || true)"
    if [[ "$status" == "In Progress" ]]; then
        echo "$out" >&2
        die "Apple was still working on $(basename "$file") after $notary_timeout; this is not a failure and the submission goes on at Apple. Submission id: ${id:-unknown}
  Follow it:  xcrun notarytool wait ${id:-<id>} --keychain-profile $notary_profile
  (or: xcrun notarytool info ${id:-<id>} --keychain-profile $notary_profile)
  This script has no resume step: when it says Accepted, run the script again, which builds and submits again (a longer wait: KEEDEX_NOTARY_TIMEOUT)."
    fi
    if [[ "$status" != "Accepted" ]]; then
        echo "$out" >&2
        if [[ -n "$id" ]]; then
            echo "==> notarytool log $id" >&2
            xcrun notarytool log "$id" --keychain-profile "$notary_profile" >&2 || true
        fi
        die "notarization of $(basename "$file") failed (status: ${status:-unknown}, notarytool exit code $rc)"
    fi
    echo "notarized: $(basename "$file") (submission $id): $status"
}

# show_signature PATH: the codesign lines that matter for a release.
show_signature() {
    codesign -dvv "$1" 2>&1 | grep -E '^(Identifier|Format|CodeDirectory|Authority|Timestamp|TeamIdentifier)' || true
}

# Without the version nothing below is worth doing. `cargo pkgid` ends in `#keedex-desktop@x.y.z`.
pkgid="$(cargo pkgid -p keedex-desktop --offline 2>/dev/null || cargo pkgid -p keedex-desktop)"
version="${pkgid##*@}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+.][0-9A-Za-z.+-]*)?$ ]] || die "cannot read the version from '$pkgid'"

host="$(rustc -vV | sed -n 's/^host: //p')"
case "$host" in
    aarch64-apple-darwin) host_arch="arm64" ;;
    x86_64-apple-darwin) host_arch="x86_64" ;;
    *) die "the host is $host, not a Mac" ;;
esac

# Both Mac targets installed? Then a universal binary; otherwise the host's only.
installed=""
if command -v rustup >/dev/null; then
    installed="$(rustup target list --installed 2>/dev/null || true)"
fi
if grep -qx aarch64-apple-darwin <<<"$installed" && grep -qx x86_64-apple-darwin <<<"$installed"; then
    targets=(aarch64-apple-darwin x86_64-apple-darwin)
    arch_label="universal"
else
    targets=("$host")
    arch_label="$host_arch"
fi
echo "==> Keedex $version, architecture: $arch_label (${targets[*]})"
if [[ -n "$app_store_profile" ]]; then
    # App Store Connect refuses arm64-only Mac apps whose minimum macOS is below 12.
    [[ "$arch_label" == "universal" ]] \
        || die "an App Store build must be universal, so both Mac targets are needed: rustup target add x86_64-apple-darwin (and aarch64-apple-darwin)"
    [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
        || die "App Store Connect wants a version of three numbers, not '$version': change the version in Cargo.toml"
fi

# --- build -------------------------------------------------------------------------------------
# `dist` is the release profile with thin LTO, one codegen unit and stripped symbols (Cargo.toml).
binaries=()
helpers=()
for target in "${targets[@]}"; do
    echo "==> cargo build --profile dist --target $target (Skia archive verified first)"
    # `pinned-skia`: the Skia crate stops the build, instead of building Skia from source, when
    # the verified archive cannot be used. The check after the build reads what its build script
    # said (the archive it took, and that it did not fall back), as a second lock on the same door.
    "$root/scripts/verify-skia.sh" --target "$target" -- \
        cargo build --profile dist --locked -p keedex-desktop --features pinned-skia --target "$target"
    "$root/scripts/verify-skia.sh" --target "$target" --check-build --profile dist --target-dir "$root/target" \
        || die "the $target build did not use the verified Skia archive"
    binaries+=("$root/target/$target/dist/keedex-desktop")
    # A build of its own: nothing of the app's features (Skia) is part of the helper.
    if [[ -z "$app_store_profile" ]]; then
        echo "==> cargo build --profile dist --target $target ($helper_name)"
        cargo build --profile dist --locked -p "$helper_name" --target "$target"
        helpers+=("$root/target/$target/dist/$helper_name")
    fi
done

rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
exe="$app/Contents/MacOS/$name"
# The app looks for the helper beside its own executable (crates/desktop/src/browser/manifest.rs).
helper="$app/Contents/MacOS/$helper_name"
if ((${#binaries[@]} == 1)); then
    cp "${binaries[0]}" "$exe"
else
    lipo -create "${binaries[@]}" -output "$exe"
fi
chmod 755 "$exe"
programs=("$exe")
if [[ -z "$app_store_profile" ]]; then
    if ((${#helpers[@]} == 1)); then
        cp "${helpers[0]}" "$helper"
    else
        lipo -create "${helpers[@]}" -output "$helper"
    fi
    chmod 755 "$helper"
    programs+=("$helper")
fi

# App Review rejects private API. winit imports these two CoreGraphics functions, and the stand-ins
# in crates/desktop/src/no_blur.rs replace them: the binary must neither import nor keep the names.
# Only the dist profile's LTO and strip remove them. (Read whole first: with pipefail, a `grep -q`
# that stops early would hide a match.)
symbols="$(nm -m "$exe")" || die "nm cannot read $exe"
if grep -qwE '_CGSMainConnectionID|_CGSSetWindowBackgroundBlurRadius' <<<"$symbols"; then
    die "the binary has private CoreGraphics names (see crates/desktop/src/no_blur.rs)"
fi

# The lowest macOS the binaries ask for, per architecture slice (the highest of them all). `vtool` prints `minos 11.0` for the arm64 slice; the x86_64 one, built for an older macOS,
# has LC_VERSION_MIN_MACOSX, where the line is `version 10.12`. A universal file is asked per slice.
min_macos=""
for arch in "${targets[@]}"; do
    case "$arch" in
        aarch64-apple-darwin) slice="arm64" ;;
        *) slice="x86_64" ;;
    esac
    for binary in "${programs[@]}"; do
        minos="$(vtool -arch "$slice" -show-build "$binary" | awk '$1 == "cmd" { old = ($2 == "LC_VERSION_MIN_MACOSX") }
            $1 == "minos" || (old && $1 == "version") { print $2; exit }')"
        [[ -n "$minos" ]] || die "cannot read the minimum macOS version of the $slice slice of $(basename "$binary")"
        if [[ -z "$min_macos" ]] || [[ "$(printf '%s\n%s\n' "$min_macos" "$minos" | sort -V | tail -1)" == "$minos" ]]; then
            min_macos="$minos"
        fi
    done
done
echo "==> minimum macOS: $min_macos"

# --- bundle ------------------------------------------------------------------------------------
cp "$mac_dir/Keedex.icns" "$app/Contents/Resources/Keedex.icns"
cp "$root/LICENSE" "$app/Contents/Resources/LICENSE"

# No CFBundleDocumentTypes on purpose: the window toolkit (winit 0.30) does not hand a Finder
# "open this file" request to the app, so declaring .kdbx would make double-click fail. See
# docs/packaging.md.
cat >"$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>$name</string>
    <key>CFBundleDisplayName</key>
    <string>$name</string>
    <key>CFBundleIdentifier</key>
    <string>$bundle_id</string>
    <key>CFBundleExecutable</key>
    <string>$name</string>
    <key>CFBundleIconFile</key>
    <string>$name</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleShortVersionString</key>
    <string>$version</string>
    <key>CFBundleVersion</key>
    <string>$version</string>
    <key>LSMinimumSystemVersion</key>
    <string>$min_macos</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.utilities</string>
    <!-- Export compliance: the app uses only standard encryption, which is exempt. -->
    <key>ITSAppUsesNonExemptEncryption</key>
    <false/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
    <key>NSHumanReadableCopyright</key>
    <string>Copyright © $copyright_year The Keedex authors. Licensed under the GNU General Public License, version 3 only.</string>
</dict>
</plist>
PLIST
plutil -lint "$app/Contents/Info.plist"

# --- Mac App Store: sign and package -----------------------------------------------------------
# A whole path of its own that ends here: nothing below (dmg, notarization, Gatekeeper) applies.
if [[ -n "$app_store_profile" ]]; then
    embedded="$app/Contents/embedded.provisionprofile"
    # `cat`, which writes only the bytes: `cp` would take along the com.apple.quarantine of a
    # downloaded profile, and App Store Connect rejects a package that has it.
    cat "$app_store_profile" >"$embedded"
    # A restrictive umask would give files only their owner can read, which App Store Connect rejects.
    chmod -R u+rwX,go+rX "$app"

    entitlements_file="$work/app-store.entitlements"
    cp "$mac_dir/app-store.entitlements" "$entitlements_file"
    /usr/libexec/PlistBuddy \
        -c "Add :com.apple.application-identifier string $app_identifier" \
        -c "Add :com.apple.developer.team-identifier string $team_id" "$entitlements_file"

    echo "==> codesign (Apple Distribution: $app_identity)"
    codesign --force --options runtime --timestamp --entitlements "$entitlements_file" -s "$app_identity" "$app"
    chmod -R u+rwX,go+rX "$app" # again, for what codesign has just written
    codesign --verify --deep --strict --verbose=2 "$app" || die "the app's signature does not verify"
    show_signature "$app"
    app_info="$(codesign -dvv "$app" 2>&1)"
    grep -q '^Authority=Apple Distribution: ' <<<"$app_info" || die "the app is not signed by an Apple Distribution authority"
    grep -qx "TeamIdentifier=$team_id" <<<"$app_info" || die "the app's TeamIdentifier is not $team_id"

    signed="$work/signed.entitlements"
    codesign -d --entitlements - --xml "$app" >"$signed" 2>/dev/null || die "cannot read the app's signed entitlements"
    echo "==> signed entitlements"
    for expected in \
        com.apple.security.app-sandbox=true \
        com.apple.security.files.user-selected.read-write=true \
        com.apple.security.files.bookmarks.app-scope=true \
        com.apple.security.network.client=true \
        "com.apple.application-identifier=$app_identifier" \
        "com.apple.developer.team-identifier=$team_id"; do
        key="${expected%%=*}"
        value="$(/usr/libexec/PlistBuddy -c "Print :$key" "$signed" 2>/dev/null || true)"
        [[ "$value" == "${expected#*=}" ]] || die "signed entitlement $key is '${value:-missing}', expected '${expected#*=}'"
        echo "$key = $value"
    done
    count="$(plutil -convert xml1 -o - "$signed" | grep -c '<key>')"
    ((count == 6)) || die "the app is signed with $count entitlements, expected the 6 above"
    cmp "$app_store_profile" "$embedded" || die "the embedded profile differs from $app_store_profile"

    pkg="$dist/$name-$version-$arch_label.pkg"
    rm -f "$pkg"
    echo "==> productbuild"
    productbuild --component "$app" /Applications --sign "$installer_identity" "$pkg"

    echo "==> check the pkg"
    pkg_info="$(pkgutil --check-signature "$pkg")" || die "the pkg's signature does not check out: $pkg_info"
    echo "$pkg_info"
    grep -qE "^ *1\. (3rd Party Mac Developer Installer|Mac Installer Distribution): .*\($team_id\)" <<<"$pkg_info" \
        || die "the pkg is not signed by a Mac installer distribution certificate of team $team_id"
    pkgutil --expand-full "$pkg" "$work/expanded"
    packed="$(find "$work/expanded" -type d -name "$name.app")"
    [[ -d "$packed" ]] || die "expected exactly one $name.app in the pkg, found: ${packed:-none}"
    codesign --verify --deep --strict --verbose=2 "$packed" || die "the signature of the app inside the pkg does not verify"
    cmp "$app_store_profile" "$packed/Contents/embedded.provisionprofile" \
        || die "the app inside the pkg lacks the provisioning profile"
    attributes="$(/usr/bin/xattr -lr "$packed")" || die "cannot list the extended attributes of the app inside the pkg"
    if grep -qF com.apple.quarantine <<<"$attributes"; then
        die "a file in the pkg has com.apple.quarantine, which App Store Connect rejects: $attributes"
    fi

    size="$(stat -f %z "$pkg")"
    sha="$(shasum -a 256 "$pkg" | awk '{ print $1 }')"
    echo
    echo "app:    $app"
    echo "pkg:    $pkg"
    echo "size:   $size bytes"
    echo "sha256: $sha"
    echo "arch:   $arch_label    minimum macOS: $min_macos"
    echo "signing: Mac App Store (Apple Distribution)"
    echo "identity: $app_identity (app), $installer_identity (pkg)"
    echo "NOT uploaded: the upload to App Store Connect is a separate step."
    exit 0
fi

# --- sign --------------------------------------------------------------------------------------
# Inside out: the helper first, under its own identifier, then the bundle, which seals it. No
# --deep when signing: it is deprecated for that, and would sign the helper again.
# check_release_signature PATH WHAT: what notarization needs of a Developer ID signature.
check_release_signature() {
    local info
    codesign --verify --strict --verbose=2 "$1"
    show_signature "$1"
    info="$(codesign -dvv "$1" 2>&1)"
    grep -q 'flags=0x[0-9a-f]*(.*runtime' <<<"$info" || die "$2 is not signed with the hardened runtime"
    grep -q '^Timestamp=' <<<"$info" || die "$2's signature has no secure timestamp"
    grep -q '^Authority=Developer ID Application: ' <<<"$info" || die "$2 is not signed by a Developer ID Application authority"
}

if [[ -z "$sign_identity" ]]; then
    echo "==> codesign (ad hoc)"
    codesign --force --identifier "$helper_id" -s - "$helper"
    codesign --force ${entitlements[@]+"${entitlements[@]}"} -s - "$app"
    codesign --verify --strict --verbose=2 "$helper"
    codesign --verify --deep --strict --verbose=2 "$app"
    # Expected to be rejected: there is no Developer ID and no notarization. Not an error here.
    spctl -a -vv "$app" || true
else
    # Hardened runtime and a secure timestamp are what notarization requires. No entitlements,
    # except those KEEDEX_ENTITLEMENTS names for the app.
    echo "==> codesign (Developer ID: $sign_identity)"
    codesign --force --options runtime --timestamp --identifier "$helper_id" -s "$sign_identity" "$helper"
    codesign --force --options runtime --timestamp ${entitlements[@]+"${entitlements[@]}"} -s "$sign_identity" "$app"
    check_release_signature "$helper" "the browser helper"
    check_release_signature "$app" "the app"
    codesign --verify --deep --strict --verbose=2 "$app"
    helper_info="$(codesign -dvv "$helper" 2>&1)"
    grep -qx "Identifier=$helper_id" <<<"$helper_info" || die "the browser helper's identifier is not $helper_id"
fi

# --- notarize and staple the app ----------------------------------------------------------------
# Before the app is copied into the dmg, so that a copy dragged out of the dmg carries the ticket.
if [[ -n "$notary_profile" ]]; then
    ditto -c -k --keepParent "$app" "$work/$name-app.zip"
    notarize "$work/$name-app.zip"
    echo "==> stapler staple $app"
    xcrun stapler staple "$app"
    xcrun stapler validate "$app"
    # Stapling adds a file to the bundle; the signature must still hold.
    codesign --verify --strict --verbose=2 "$app"
fi

# --- dmg ---------------------------------------------------------------------------------------
dmg="$dist/$name-$version-$arch_label.dmg"
stage="$work/dmg"
mkdir "$stage"
ditto "$app" "$stage/$name.app"
ln -s /Applications "$stage/Applications"
rm -f "$dmg"
echo "==> hdiutil create"
hdiutil create -quiet -volname "$name" -srcfolder "$stage" -fs HFS+ -format UDZO -ov "$dmg"

if [[ -n "$sign_identity" ]]; then
    echo "==> codesign the dmg"
    codesign --force --timestamp --identifier "$bundle_id.dmg" -s "$sign_identity" "$dmg"
    codesign --verify --strict --verbose=2 "$dmg"
    show_signature "$dmg"
fi
if [[ -n "$notary_profile" ]]; then
    notarize "$dmg"
    echo "==> stapler staple $dmg"
    xcrun stapler staple "$dmg"
    xcrun stapler validate "$dmg"
fi

# --- Gatekeeper --------------------------------------------------------------------------------
# A real check when notarized; when only signed, the rejection is expected and only shown.
if [[ -n "$sign_identity" ]]; then
    echo "==> spctl (Gatekeeper)"
    app_ok=0
    dmg_ok=0
    app_out="$(spctl -a -vv -t exec "$app" 2>&1)" && grep -q 'source=Notarized Developer ID' <<<"$app_out" && app_ok=1
    dmg_out="$(spctl -a -vv -t open --context context:primary-signature "$dmg" 2>&1)" && grep -q 'source=Notarized Developer ID' <<<"$dmg_out" && dmg_ok=1
    echo "$app_out"
    echo "$dmg_out"
    if [[ -n "$notary_profile" ]]; then
        ((app_ok)) || die "Gatekeeper does not accept the app as Notarized Developer ID"
        ((dmg_ok)) || die "Gatekeeper does not accept the dmg as Notarized Developer ID"
    fi
fi

size="$(stat -f %z "$dmg")"
sha="$(shasum -a 256 "$dmg" | awk '{ print $1 }')"
echo
echo "app:    $app"
echo "dmg:    $dmg"
echo "size:   $size bytes"
echo "sha256: $sha"
echo "arch:   $arch_label    minimum macOS: $min_macos"
echo "signing: $sign_mode"
if [[ -n "$sign_identity" ]]; then
    echo "identity: $sign_identity"
fi
if [[ -n "$sign_identity" && -z "$notary_profile" ]]; then
    echo "NOT notarized: Gatekeeper will reject it on other Macs. Set KEEDEX_NOTARY_PROFILE to notarize."
fi
