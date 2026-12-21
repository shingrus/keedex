#!/usr/bin/env bash
# Regenerates Keedex.icns and icon-1024.png in this folder from the project's icon, site/favicon.svg.
#
#   crates/desktop/packaging/macos/make-icon.sh
#
# Needs only cargo and what macOS ships (iconutil). The SVG is rendered by the `render_icon`
# example of the desktop crate (see its header: artwork at 824/1024 of a transparent canvas, every
# size rendered from the SVG). The results are committed, so scripts/package-macos.sh does not
# have to run this; run it only when site/favicon.svg changes.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../../.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/keedex-icon.XXXXXX")"
trap 'rm -rf "$work"' EXIT

cd "$root"
CARGO_INCREMENTAL=0 cargo run --quiet -p keedex-desktop --example render_icon -- \
    "$root/site/favicon.svg" "$work/Keedex.iconset"
iconutil --convert icns --output "$here/Keedex.icns" "$work/Keedex.iconset"
cp "$work/Keedex.iconset/icon_512x512@2x.png" "$here/icon-1024.png"
echo "wrote $here/Keedex.icns and $here/icon-1024.png"
