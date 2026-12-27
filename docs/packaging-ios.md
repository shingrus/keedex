# Packaging the iOS app

The app is in `ios/` and links the Rust core through the bindings of `crates/ffi`. For the desktop
app see [packaging.md](packaging.md) and [packaging-windows.md](packaging-windows.md).

It needs a Mac with Xcode (and its iOS SDK), and rustup with the iOS targets:

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
```

`cargo` has to be on the `PATH`.

## Build

```sh
scripts/build-ios.sh
```

It builds the Rust library for the iPhone and the Simulator and the Swift bindings into
`ios/Generated/` (git-ignored). Run it before building `ios/Keedex.xcodeproj` in Xcode, and again
after a change of the Rust code. It signs and sends nothing.

## Archive for TestFlight

```sh
KEEDEX_IOS_TEAM=TEAMID KEEDEX_IOS_BUILD=1 scripts/archive-ios.sh           # an .ipa on this Mac
KEEDEX_IOS_TEAM=TEAMID KEEDEX_IOS_BUILD=2 scripts/archive-ios.sh --upload  # sent to Apple
```

It runs `build-ios.sh`, archives the app in Release and exports it for App Store Connect, into
`dist/ios/` (git-ignored). Signing is Xcode's automatic signing with `-allowProvisioningUpdates`,
so Xcode must be signed in to the team, and may make certificates, identifiers and profiles
there. An upload also needs the app (bundle id `app.keedex.ios`) to exist in App Store Connect.

- `KEEDEX_IOS_TEAM`: the team id. Required, and never committed.
- `KEEDEX_IOS_BUILD`: the build number, 1 if unset. Raise it for every upload of the same version.
- The version is `MARKETING_VERSION` in the Xcode project. It is the iOS app's own and does not
  follow `Cargo.toml`: raise it before every upload.

Export compliance (encryption) is answered in App Store Connect; the app's `Info.plist` says
nothing about it.

## What is in the bundle for Apple

- The icon, `ios/Keedex/Assets.xcassets`. It is drawn from `site/favicon.svg`; after a change of
  that file:

  ```sh
  cargo run -p keedex-desktop --example render_icon -- site/favicon.svg \
      ios/Keedex/Assets.xcassets/AppIcon.appiconset/icon-1024.png
  ```

- The privacy manifest, `ios/Keedex/PrivacyInfo.xcprivacy`: no tracking and no collected data,
  and the reasons for `UserDefaults` and for file metadata (the picked file's modification date, and
  the `fstat` calls of the Rust standard library). A new use of one
  of Apple's "required reason" APIs has to be added there.
