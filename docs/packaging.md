# Packaging the desktop app for macOS

`scripts/package-macos.sh` builds `Keedex.app` and a `.dmg`. By default the build is **local and
unsigned** in the sense that matters to Apple: ad-hoc signed only, no Developer ID, no
notarization, nothing sent anywhere. With two environment variables the same script produces a
**Developer ID signed, notarized and stapled** app and dmg; that build **sends the app and the dmg
to Apple's notary service**. Nothing is ever published by the script.

## Build

```sh
scripts/package-macos.sh
```

Run it from anywhere. It needs `cargo` and what macOS ships (`lipo`, `vtool`, `plutil`,
`codesign`, `hdiutil`, `shasum`, `ditto`); no network if cargo's cache has the dependencies. The signed
build also uses `security` and Xcode's `xcrun notarytool` / `xcrun stapler`, and notarizing
needs the network.

Output, in `dist/` (git-ignored):

| File | What it is |
|---|---|
| `dist/Keedex.app` | The bundle, ad-hoc signed (Developer ID signed with `KEEDEX_SIGN_IDENTITY`) |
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
2. **Signs the app** with `codesign --force --options runtime --timestamp -s <identity>`: the
   hardened runtime and a secure timestamp, which notarization requires. No entitlements file
   (the app needs none: no JIT, no unsigned memory, no camera or microphone) and no `--deep`
   (deprecated for signing; the bundle is one executable with nothing nested). It verifies the
   signature and prints the `Authority`, `TeamIdentifier`, `flags=0x10000(runtime)` and
   `Timestamp` lines of `codesign -dvv`, and stops unless `Authority=Developer ID Application: `
   is among them.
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
      Application: ..."`. The bundle has one executable and nothing nested, so there is no
      inside-out signing and no `--deep`.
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
