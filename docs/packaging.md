# Packaging the desktop app for macOS

`scripts/package-macos.sh` builds `Keedex.app` and a `.dmg`. By default the build is **local and
unsigned** in the sense that matters to Apple: ad-hoc signed only, no Developer ID, no
notarization, nothing sent anywhere. With two environment variables the same script produces a
**Developer ID signed, notarized and stapled** app and dmg; that build **sends the app and the dmg
to Apple's notary service**. Nothing is ever published by the script. To publish a release, see
[releasing.md](releasing.md).

## Build

```sh
scripts/package-macos.sh
```

Run it from anywhere. It needs `cargo` and what macOS ships (`lipo`, `vtool`, `plutil`,
`codesign`, `hdiutil`, `shasum`, `ditto`, `curl`); no network if cargo's cache has the dependencies
and `dist/skia-binaries/` holds the verified Skia archive (see below). The signed
build also uses `security` and Xcode's `xcrun notarytool` / `xcrun stapler`, and notarizing
needs the network.

Output, in `dist/` (git-ignored):

| File | What it is |
|---|---|
| `dist/Keedex.app` | The bundle, ad-hoc signed (Developer ID signed with `KEEDEX_SIGN_IDENTITY`). In `Contents/MacOS`: the app (`Keedex`) and `keedex-browser-host`, the [browser integration](browser-integration.md)'s helper |
| `dist/Keedex-<version>-<arch>.dmg` | Compressed disk image: `Keedex.app` and a link to `/Applications` |

The script prints the path, size and SHA-256 of the dmg at the end, and how it was signed
(`ad-hoc`, `Developer ID, not notarized`, or `Developer ID, notarized and stapled`) with the
identity.

### Signed and notarized build

Three environment variables, all optional:

| Variable | Meaning |
|---|---|
| `KEEDEX_SIGN_IDENTITY` | A **Developer ID Application** identity, by name, such as `Developer ID Application: Igor Yermakov (37FL6WYKC4)`, or by SHA-1 hash (see `security find-identity -v -p codesigning`). Any other kind of identity (`Apple Development`, ...) is refused. Unset: ad-hoc signature, as above. |
| `KEEDEX_NOTARY_PROFILE` | The name of a `notarytool` keychain profile (set up once, below). Only allowed together with `KEEDEX_SIGN_IDENTITY`. Unset: signed but not notarized. |
| `KEEDEX_NOTARY_TIMEOUT` | How long to wait for Apple, per submission (the app and the dmg each): seconds, or a number with `s`, `m` or `h`, as `notarytool --timeout`. Default `1h`. Only used with `KEEDEX_NOTARY_PROFILE`. |

Signed only (not notarized; Gatekeeper still rejects it on other Macs):

```sh
KEEDEX_SIGN_IDENTITY="Developer ID Application: Igor Yermakov (37FL6WYKC4)" \
    scripts/package-macos.sh
```

Signed, notarized and stapled (the release build):

```sh
KEEDEX_SIGN_IDENTITY="Developer ID Application: Igor Yermakov (37FL6WYKC4)" \
KEEDEX_NOTARY_PROFILE=keedex \
    scripts/package-macos.sh
```

**One-time setup of the notary profile.** Make an app-specific password at
[account.apple.com](https://account.apple.com) (Sign-In and Security → App-Specific Passwords), then
run:

```sh
xcrun notarytool store-credentials keedex --apple-id <apple-id> --team-id 37FL6WYKC4
```

`notarytool` asks for the password; type it there. It is stored in the login keychain under the
profile name `keedex`; the script never sees it and nothing is written to the repository.

What the signed build does, in order:

1. **Checks before the cargo build:** the identity is valid in the keychain and its line in
   `security find-identity` says `Developer ID Application:` (a name or a hash both work; an
   `Apple Development` identity is refused); `codesign` can sign a probe (a copy of `/usr/bin/true`)
   with it, `--timestamp` included, which proves the key is usable (a locked keychain, as over SSH,
   fails here) and Apple's timestamp server is reachable; and, with a profile,
   `xcrun notarytool history --keychain-profile <profile>` works (this asks Apple's service, so it
   also needs the network). A wrong setting stops the script in seconds.
2. **Signs inside out:** first `Contents/MacOS/keedex-browser-host`, with
   `codesign --force --options runtime --timestamp --identifier app.keedex.desktop.browser-host
   -s <identity>`, then the bundle with `codesign --force --options runtime --timestamp -s
   <identity>`: the hardened runtime and a secure timestamp, which notarization requires. No
   entitlements file (neither program needs one: no JIT, no unsigned memory, no camera or
   microphone) and no `--deep` when signing (deprecated, and it would sign the helper again under
   another identifier). It verifies both signatures, prints their `Authority`, `TeamIdentifier`,
   `flags=0x10000(runtime)` and `Timestamp` lines of `codesign -dvv`, and stops unless each has
   the runtime flag, a timestamp and `Authority=Developer ID Application: `. With
   `KEEDEX_ENTITLEMENTS` the app (not the helper) is signed with that file.
3. **Notarizes the app** (profile set): zips it with `ditto -c -k --keepParent`, submits the zip
   with `notarytool submit --wait --timeout <KEEDEX_NOTARY_TIMEOUT>`. On `Invalid` or `Rejected` it
   prints Apple's log (`notarytool log`) and stops. If the wait runs out (status `In Progress`;
   Apple is slow, not refusing) it is not treated as a failure and no log is fetched: the script
   stops and prints the submission id with the commands to follow it
   (`xcrun notarytool wait <id> --keychain-profile <profile>`). The script has no resume step:
   once Apple has accepted the submission, run the script again (it builds and submits again) or
   raise `KEEDEX_NOTARY_TIMEOUT`. Then `stapler staple` and `stapler validate`. The app is stapled
   **before** it is copied into the dmg, so a copy dragged out of the dmg opens offline.
4. **Builds and signs the dmg** (`codesign --force --timestamp --identifier app.keedex.desktop.dmg`,
   a stable identifier); with a profile it also submits,
   staples and validates the dmg.
5. **Gatekeeper checks:** `spctl -a -vv -t exec` on the app and
   `spctl -a -vv -t open --context context:primary-signature` on the dmg. When notarized both must
   say `accepted` / `source=Notarized Developer ID` or the script fails; when only signed they are
   shown and the expected rejection is not an error.

Temporary files (the app's zip, the signing probe and the dmg staging folder; the dmg itself is
submitted as it is) live in one `mktemp` directory that is
removed when the script ends, however it ends.

- **The helper.** `keedex-browser-host` is built with the same profile for the same targets
  (and joined with `lipo` the same way), without the Skia features, which it does not use.
- **Profile.** It builds with `--profile dist` (see the workspace `Cargo.toml`): release with
  thin LTO, one codegen unit and stripped symbols. Default features only, so none of the
  `selftest` hooks are in the binary.
- **Architecture.** The host's by default (`arm64` on Apple Silicon). When rustup has both
  `aarch64-apple-darwin` and `x86_64-apple-darwin` installed (`rustup target add ...`, which the
  script never does for you) it builds both and joins them with `lipo` into one universal binary;
  the dmg is then named `...-universal.dmg`. So a Mac that has `x86_64-apple-darwin` installed for
  the App Store build makes a universal Developer ID dmg too: `Keedex-<version>-universal.dmg`.
- **Version.** From the crate version (`[workspace.package]` in `Cargo.toml`), into
  `CFBundleShortVersionString` and `CFBundleVersion`.
- **Minimum macOS.** Read from the built binaries (`vtool -show-build`) and written as
  `LSMinimumSystemVersion`.
- **Icon.** `crates/desktop/packaging/macos/Keedex.icns` is committed, rendered from
  `site/favicon.svg` at 80% of a transparent canvas. After changing the favicon, run
  `crates/desktop/packaging/macos/make-icon.sh` and commit the two files it rewrites.

## Sandboxed build (Mac App Store)

```
KEEDEX_ENTITLEMENTS=crates/desktop/packaging/macos/app-store.entitlements scripts/package-macos.sh
```

The same app, signed with these entitlements (without the variable the script signs as before):

| Entitlement (`com.apple.security.`) | Why |
|---|---|
| `app-sandbox` | the App Store requires it |
| `files.user-selected.read-write` | open and save the files picked in the Open and Save panels |
| `files.bookmarks.app-scope` | open a remembered database again after a restart |
| `network.client` | sharing through 1time.io |

A real sandboxed run is **not verified**: it has only been built and signed. What is left for the
store is in [backlog.md](backlog.md), "Mac App Store".

### App Store package

```
KEEDEX_APP_STORE_PROFILE=~/.appstoreconnect/Keedex_App_Store.provisionprofile scripts/package-macos.sh
```

The variable is the path to the Mac App Store provisioning profile. It is read from there and put
into the bundle as `Contents/embedded.provisionprofile`; it is never copied into the repository.
The mode brings its own entitlements, so it cannot be combined with `KEEDEX_SIGN_IDENTITY`,
`KEEDEX_NOTARY_PROFILE` or `KEEDEX_ENTITLEMENTS`.

- **The profile** must be the Mac App Store distribution profile of
  `37FL6WYKC4.app.keedex.desktop`, not expired (a development or Developer ID profile is refused),
  and must contain the certificate of an Apple Distribution identity in the keychains.
- **The build is universal**: both `aarch64-apple-darwin` and `x86_64-apple-darwin` must be
  installed (`rustup target add x86_64-apple-darwin`), because App Store Connect refuses an
  arm64-only Mac app whose minimum macOS is below 12. The crate version must be three numbers
  (`X.Y.Z`).
- **Checked before the build:** all of the above, the installer identity of team `37FL6WYKC4`, and
  that both keys can sign (codesign and pkgbuild probes).
- **No browser helper.** `keedex-browser-host` is neither built nor put into the bundle: the
  sandboxed app cannot set browsers up, and the store takes no nested program without the sandbox.
  Switching the [browser integration](browser-integration.md) on there says the helper is missing.
- **Signed with:** the app with the *Apple Distribution* identity (hardened runtime, the four
  sandbox entitlements plus the application and team identifiers), the package with the
  *3rd Party Mac Developer Installer* (or *Mac Installer Distribution*) identity.
- **Output:** `dist/Keedex.app` and `dist/Keedex-<version>-universal.pkg`. No dmg, no notarization
  and no Gatekeeper check: Gatekeeper rejects Apple Distribution signatures by design. That
  `dist/Keedex.app` is for the store and is not meant to run on this Mac.

The script **does not upload**. Each upload to App Store Connect needs a higher `CFBundleVersion`
than the last one. The script sets `CFBundleVersion` = `CFBundleShortVersionString` = the crate
version, so every upload needs a new crate version (there is no separate build number).

## Skia binary verification

The desktop app renders with Skia (the `skia-bindings` crate, through Slint's Skia renderer).
At build time `skia-bindings` downloads a **prebuilt** Skia archive from
`https://github.com/rust-skia/skia-binaries/releases/download/<skia-bindings version>/skia-binaries-<key>.tar.gz`
(`<key>` = first 20 hex of the rust-skia commit, the target, the Skia features) and links it.
It checks nothing: the key is only part of the file name, and its own source says `TODO: verify key`.
So `scripts/verify-skia.sh` pins the archive instead:

- It holds, per target (`aarch64-apple-darwin`, `x86_64-apple-darwin`), the archive name and
  SHA-256 for the pinned `skia-bindings` version, and refuses to run unless `Cargo.lock` still has
  exactly that version and crates.io checksum.
- It downloads the archive (https only) into `dist/skia-binaries/` (git-ignored; override with
  `KEEDEX_SKIA_CACHE` or `--cache DIR`) or, if it is already there, only re-hashes it, with no
  network. A mismatch fails the run: a bad download is kept as `<name>.rejected`, a bad cached file
  is left in place; nothing is deleted.
- It then runs the build with `SKIA_BINARIES_URL=file://<that file>`; `skia-bindings` supports
  `file://` URLs and reads the file directly, so the build links exactly the verified bytes.
  It refuses to run when any variable the build script reads to skip the archive is **set** (an
  empty value counts too): `FORCE_SKIA_BUILD`, `FORCE_SKIA_BINARIES_DOWNLOAD`, `SKIA_SOURCE_DIR`,
  `SKIA_LIBRARY_SEARCH_PATH`, `SKIA_USE_SYSTEM_LIBRARIES`, `SKIA_GN_ARGS`, `SKIA_GN_COMMAND`,
  `SKIA_NINJA_COMMAND`, `SKIA_BUILD_DEFINES`; or `SKIA_DEBUG` / `DOCS_RS` set to anything but `0`;
  or when a cargo config file (`.cargo/config.toml` here, above, or in `$CARGO_HOME`) names one.
- In `-- cargo ...` mode it reads the command's own `--target` (`--target X` or `--target=X`; the
  words after a second `--` are not cargo's), or `$CARGO_BUILD_TARGET`, or this Mac's target, and
  fails if that differs from the target the archive is for (without `--target` of its own, the
  script takes the command's).

`scripts/package-macos.sh` does this for every target it builds, with two more locks on the same
door (see "Residual risk" below). By hand:

```sh
scripts/verify-skia.sh                       # verify (download if needed) for this Mac, print the path
scripts/verify-skia.sh --target all          # both Mac targets
scripts/verify-skia.sh -- cargo build --profile dist -p keedex-desktop
eval "$(scripts/verify-skia.sh --env)"       # or export SKIA_BINARIES_URL in the current shell
# after a build for a target: did it use the verified archive? (package-macos.sh does this)
scripts/verify-skia.sh --target aarch64-apple-darwin --check-build --profile dist
```

Plain `cargo build` without it still works and still downloads the unchecked archive; the pin only
covers builds that go through the script.

**Residual risk, and the two locks on it.** If the archive is unreadable when the build script runs,
`skia-bindings` does not fail: it falls back to building Skia from source (downloading Skia's source
from GitHub). `scripts/package-macos.sh` closes that two ways:

1. It builds with `--features pinned-skia`. That feature (macOS only; nothing on other systems)
   adds `skia-bindings`, at its exact pinned version and with no default features, as a direct
   dependency with its `no-compile` feature switched on, so the fallback is a **build error**
   (`Refusing to full-build skia with no-compile feature`) and not a silent source build. It is the
   same crate that Slint's Skia renderer already depends on: the resolved versions and the Skia
   features (so the archive's name) do not change, and a plain `cargo build` does not use it. In
   `Cargo.lock` it only shows as one more entry in `keedex-desktop`'s dependency list.
2. After each build it runs `scripts/verify-skia.sh --check-build`, which reads what the
   `skia-bindings` build script printed for that target and profile
   (`target/<target>/dist/build/skia-bindings*/...`) and fails unless it says
   `DOWNLOAD AND INSTALL SUCCEEDED` from `file://<the verified archive>` and has no line about a
   failed download, a retry or a build from source.

**Updating the pin** (when `skia-bindings` in `Cargo.lock` changes; the script will say so):

```sh
# 1. new version, crates.io checksum and the Skia features cargo enables
grep -A3 '^name = "skia-bindings"' Cargo.lock
cargo tree -p keedex-desktop -e features -i skia-bindings | grep 'skia-bindings feature'
# 2. the key's commit: first 20 hex of "sha1" in the crate's vcs info
cat ~/.cargo/registry/src/*/skia-bindings-<version>/.cargo_vcs_info.json
# 3. fetch both archives and hash them. Features in the name are sorted, joined by '-', and
#    jpeg-decode / jpeg-encode become jpegd / jpege, e.g. ganesh-gl-jpegd-jpege-metal-pdf
v=<version>; commit=<20-hex>; features=<features>
for t in aarch64-apple-darwin x86_64-apple-darwin; do
  curl -fL -o /tmp/s-$t.tar.gz "https://github.com/rust-skia/skia-binaries/releases/download/$v/skia-binaries-$commit-$t-$features.tar.gz"
  shasum -a 256 /tmp/s-$t.tar.gz
done
```

Put the new version, crates.io checksum (`pinned_version`, `pinned_crate_checksum`), `key_commit`,
`key_features` and the two SHA-256 values into `scripts/verify-skia.sh`, and the same version (`=<version>`)
into the `skia-bindings` line of `crates/desktop/Cargo.toml` (cargo refuses to build if it does not match
the lock), then run
`scripts/verify-skia.sh --target all` and review the diff. Compare the hashes against a second
source if you can (another machine, or the archive `cargo build` itself cached under
`target/*/build/skia-bindings/*/out/.cache/`) before trusting them: a pin only protects against later
changes, not against a bad first download.

## Using it: what "unsigned" means

This section is about the default, ad-hoc build. A notarized build opens like any downloaded app.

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

The signing items are done by the script (see "Signed and notarized build"); the rest is not.

- [x] Apple Developer Program membership and a **Developer ID Application** certificate (the
      identity is in the maintainer's login keychain).
- [x] Signing with it: `codesign --force --options runtime --timestamp -s "Developer ID
      Application: ..."`. The bundle has two executables, signed inside out (the helper, then the
      bundle), with no `--deep`.
- [x] **Hardened runtime** (`--options runtime`) with no entitlements file: the app needs none (no
      JIT, no unsigned memory, no camera/microphone). Add one only if a future feature needs it.
- [x] Sign the dmg too.
- [x] **Notarization** of the app and the dmg with `notarytool submit --wait` and the log printed
      if it fails (set `KEEDEX_NOTARY_PROFILE`).
- [x] **Stapling** of the app (before it goes into the dmg) and the dmg, validated with
      `xcrun stapler validate` and `spctl`.
- [ ] A universal binary (both targets installed in the release environment) or separate
      arm64 and x86_64 downloads.
- [ ] Release builds in CI from a tagged commit, a published checksum, and a place to download
      from.
- [ ] An **update channel** (a signed appcast, for example Sparkle, or a notice inside the app),
      and a way to tell users that an update exists.
- [ ] The `.kdbx` document type (see above), if double-click should work.
