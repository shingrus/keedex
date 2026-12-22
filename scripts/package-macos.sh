#!/usr/bin/env bash
# Builds an UNSIGNED (ad-hoc signed only) macOS app bundle and a .dmg of the desktop app, for
# running on your own Mac. Nothing is uploaded, notarized or published.
#
#   scripts/package-macos.sh
#
# Output, under dist/ (git-ignored):
#   dist/Keedex.app                         the bundle
#   dist/Keedex-<version>-<arch>.dmg        compressed disk image: Keedex.app + a link to /Applications
#
# What it does:
#   1. cargo build --profile dist -p keedex-desktop (default features: no `selftest` hooks).
#      Host architecture only, unless rustup has BOTH aarch64-apple-darwin and x86_64-apple-darwin
#      installed: then both are built and joined with lipo into a universal binary. It never
#      installs a target. The prebuilt Skia archive each build links is first checked against a
#      pinned SHA-256 by scripts/verify-skia.sh, and the build uses that verified file. The
#      build then stops if Skia would be built from source (`--features pinned-skia`), and the
#      script fails if the build script's own output does not say that it took the verified file.
#   2. Assembles dist/Keedex.app: the binary, Info.plist (the version comes from the crate, the
#      minimum macOS version from the built binary), Keedex.icns (committed, see
#      crates/desktop/packaging/macos/make-icon.sh) and the LICENSE.
#   3. Signs it ad hoc (`codesign -s -`), which is what lets it run on Apple Silicon, and checks
#      the signature. Gatekeeper still rejects it as unnotarized: see docs/packaging.md.
#   4. Builds the dmg with hdiutil and prints its path, size and SHA-256.
#
# Needs only cargo (rustup's, for the target check) and what macOS ships: lipo, vtool, plutil,
# codesign, spctl, hdiutil, shasum, curl. Works offline when cargo's cache has the dependencies and
# dist/skia-binaries/ already holds the verified Skia archive.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

mac_dir="$root/crates/desktop/packaging/macos"
dist="$root/dist"
app="$dist/Keedex.app"
name="Keedex"
bundle_id="app.keedex.desktop"
copyright_year="2026"

die() { echo "package-macos: $*" >&2; exit 1; }

[[ "$(uname -s)" == "Darwin" ]] || die "this builds a macOS app and must run on macOS"
for tool in cargo rustc lipo vtool plutil codesign hdiutil shasum; do
    command -v "$tool" >/dev/null || die "$tool not found"
done
[[ -f "$mac_dir/Keedex.icns" ]] || die "$mac_dir/Keedex.icns is missing (run make-icon.sh there)"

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

# --- build -------------------------------------------------------------------------------------
# `dist` is the release profile with thin LTO, one codegen unit and stripped symbols (Cargo.toml).
binaries=()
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
done

rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
exe="$app/Contents/MacOS/$name"
if ((${#binaries[@]} == 1)); then
    cp "${binaries[0]}" "$exe"
else
    lipo -create "${binaries[@]}" -output "$exe"
fi
chmod 755 "$exe"

# The lowest macOS the binary asks for, per architecture slice (the highest of them for a universal
# one). `vtool` prints `minos 11.0` for the slice; a universal file is asked for each slice.
min_macos=""
for arch in "${targets[@]}"; do
    case "$arch" in
        aarch64-apple-darwin) slice="arm64" ;;
        *) slice="x86_64" ;;
    esac
    minos="$(vtool -arch "$slice" -show-build "$exe" | awk '$1 == "minos" { print $2; exit }')"
    [[ -n "$minos" ]] || die "cannot read the minimum macOS version of the $slice slice"
    if [[ -z "$min_macos" ]] || [[ "$(printf '%s\n%s\n' "$min_macos" "$minos" | sort -V | tail -1)" == "$minos" ]]; then
        min_macos="$minos"
    fi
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

# --- sign (ad hoc) -----------------------------------------------------------------------------
echo "==> codesign (ad hoc)"
codesign --force --deep -s - "$app"
codesign --verify --deep --strict --verbose=2 "$app"
# Expected to be rejected: there is no Developer ID and no notarization. Not an error here.
spctl -a -vv "$app" || true

# --- dmg ---------------------------------------------------------------------------------------
dmg="$dist/$name-$version-$arch_label.dmg"
stage="$(mktemp -d "${TMPDIR:-/tmp}/keedex-dmg.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
ditto "$app" "$stage/$name.app"
ln -s /Applications "$stage/Applications"
rm -f "$dmg"
echo "==> hdiutil create"
hdiutil create -quiet -volname "$name" -srcfolder "$stage" -fs HFS+ -format UDZO -ov "$dmg"

size="$(stat -f %z "$dmg")"
sha="$(shasum -a 256 "$dmg" | awk '{ print $1 }')"
echo
echo "app:    $app"
echo "dmg:    $dmg"
echo "size:   $size bytes"
echo "sha256: $sha"
echo "arch:   $arch_label    minimum macOS: $min_macos"
