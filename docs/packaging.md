# Packaging the desktop app for macOS

`scripts/package-macos.sh` builds `Keedex.app` and a `.dmg` for use on your own Mac. It is
**unsigned** in the sense that matters to Apple: no Developer ID, no notarization. Nothing is
uploaded or published.

## Build

```sh
scripts/package-macos.sh
```

Run it from anywhere. It needs `cargo` and what macOS ships (`lipo`, `vtool`, `plutil`,
`codesign`, `hdiutil`, `shasum`); no network if cargo's cache has the dependencies.

Output, in `dist/` (git-ignored):

| File | What it is |
|---|---|
| `dist/Keedex.app` | The bundle, ad-hoc signed |
| `dist/Keedex-<version>-<arch>.dmg` | Compressed disk image: `Keedex.app` and a link to `/Applications` |

The script prints the path, size and SHA-256 of the dmg at the end.

- **Profile.** It builds with `--profile dist` (see the workspace `Cargo.toml`): release with
  thin LTO, one codegen unit and stripped symbols. Default features only, so none of the
  `selftest` hooks are in the binary.
- **Architecture.** The host's by default (`arm64` on Apple Silicon). When rustup has both
  `aarch64-apple-darwin` and `x86_64-apple-darwin` installed (`rustup target add ...`, which the
  script never does for you) it builds both and joins them with `lipo` into one universal binary;
  the dmg is then named `...-universal.dmg`.
- **Version.** From the crate version (`[workspace.package]` in `Cargo.toml`), into
  `CFBundleShortVersionString` and `CFBundleVersion`.
- **Minimum macOS.** Read from the built binary (`vtool -show-build`) and written as
  `LSMinimumSystemVersion`.
- **Icon.** `crates/desktop/packaging/macos/Keedex.icns` is committed, rendered from
  `site/favicon.svg` at 80% of a transparent canvas. After changing the favicon, run
  `crates/desktop/packaging/macos/make-icon.sh` and commit the two files it rewrites.

## Using it: what "unsigned" means

Install: open the dmg, drag Keedex to Applications (or run it from `dist/` as it is).

A copy you built yourself has no quarantine attribute, so macOS normally just opens it. The
ad-hoc signature is what lets it run on Apple Silicon at all. `spctl -a -vv dist/Keedex.app`
still says it is rejected, because Gatekeeper's check wants a Developer ID and a notarization
ticket; that check only runs on files that carry the quarantine attribute.

If macOS does stop the app (a copy that came through a browser, AirDrop or a download has the
attribute):

- right-click (or Control-click) Keedex → **Open** → **Open**; or
- try to open it once, then **System Settings → Privacy & Security** → scroll down → **Open
  Anyway**; or
- remove the attribute: `xattr -dr com.apple.quarantine /Applications/Keedex.app`.

Do this only for a copy you built yourself or got from someone you trust.

Settings are kept outside the bundle, in `~/Library/Application Support/Keedex/` (the list of
recent databases), exactly as for the unbundled binary. Deleting the app leaves that folder.

## Opening a `.kdbx` by double-click does not work yet

The bundle declares no document type for `.kdbx`, on purpose. Finder opens a document by sending
the app an "open file" event, and the window toolkit (winit 0.30, through Slint) does not deliver
it: the app takes a path only from the command line, from drag and drop onto the window, and from
the file dialog. Declaring the type now would make double-click (and dropping a file on the Dock
icon) fail with an error instead of doing nothing.

It needs: a handler for the macOS `application:openURLs:` call (an `NSApplicationDelegate`
method), forwarding the path to the same code as `dropped` in `crates/desktop/src/app.rs`; then
`CFBundleDocumentTypes` (role Viewer or Editor) with a UTI for `.kdbx` in the Info.plist, and
also handling a file arriving while the app already runs.

## A public release would additionally need

None of this is done; this is the checklist.

- [ ] Apple Developer Program membership and a **Developer ID Application** certificate.
- [ ] Signing with it: `codesign --force --options runtime --timestamp -s "Developer ID
      Application: ..."`, inside-out for anything nested, instead of the ad-hoc signature.
- [ ] **Hardened runtime** (`--options runtime`) with an entitlements file; start with none and
      add only what the app needs (nothing is expected: no JIT, no unsigned memory, no
      camera/microphone).
- [ ] Sign the dmg too.
- [ ] **Notarization**: `xcrun notarytool submit Keedex-<version>.dmg --keychain-profile ...
      --wait`, and read the log if it fails.
- [ ] **Stapling**: `xcrun stapler staple Keedex-<version>.dmg` (and the app), so it opens
      offline; check with `spctl -a -vv -t install` and `xcrun stapler validate`.
- [ ] A universal binary (both targets installed in the release environment) or separate
      arm64 and x86_64 downloads.
- [ ] Release builds in CI from a tagged commit, a published checksum, and a place to download
      from.
- [ ] An **update channel** (a signed appcast, for example Sparkle, or a notice inside the app),
      and a way to tell users that an update exists.
- [ ] The `.kdbx` document type (see above), if double-click should work.
