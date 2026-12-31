#!/usr/bin/env bash
# Builds what the iOS app (ios/Keedex.xcodeproj) links: the Rust library for the iPhone and for the
# Simulator, and the Swift bindings to it. Run it before building in Xcode, and again after a change
# of the Rust code.
#
#   scripts/build-ios.sh
#
# Output, under ios/Generated/ (git-ignored):
#   KeedexFFI.xcframework   the static libraries, with the C header and module map
#   keedex_ffi.swift        the Swift side of the bindings
#
# Needs rustup with the targets below, and Xcode. It installs nothing.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

out="$root/ios/Generated"
target_dir="${CARGO_TARGET_DIR:-$root/target}"
targets=(aarch64-apple-ios aarch64-apple-ios-sim)
# The same as the Xcode project's deployment target.
export IPHONEOS_DEPLOYMENT_TARGET=17.0

die() { echo "build-ios: $*" >&2; exit 1; }

[[ "$(uname -s)" == "Darwin" ]] || die "this builds for iOS and must run on macOS"
for tool in cargo rustup xcodebuild; do
    command -v "$tool" >/dev/null || die "$tool not found"
done
installed="$(rustup target list --installed)"
for target in "${targets[@]}"; do
    grep -qx "$target" <<<"$installed" || die "missing target; run: rustup target add ${targets[*]}"
done

for target in "${targets[@]}"; do
    cargo build --release -p keedex-ffi --lib --target "$target"
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The bindings are read from a built library; they are the same for every target.
cargo run -p keedex-ffi --features bindgen --bin uniffi-bindgen -- generate \
    "$target_dir/aarch64-apple-ios-sim/release/libkeedex_ffi.a" \
    --language swift --no-format --out-dir "$work/bindings"

mkdir "$work/headers"
cp "$work/bindings/keedex_ffiFFI.h" "$work/headers/"
cp "$work/bindings/keedex_ffiFFI.modulemap" "$work/headers/module.modulemap"

libraries=()
for target in "${targets[@]}"; do
    libraries+=(-library "$target_dir/$target/release/libkeedex_ffi.a" -headers "$work/headers")
done

mkdir -p "$out"
rm -rf "$out/KeedexFFI.xcframework"
xcodebuild -create-xcframework "${libraries[@]}" -output "$out/KeedexFFI.xcframework"
cp "$work/bindings/keedex_ffi.swift" "$out/"
