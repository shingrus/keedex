# Releasing Keedex for macOS

The steps to publish a new macOS release, in order. Replace `X.Y.Z` with the new version. The
details live in [packaging.md](packaging.md) (the build, signing and notarization) and
[website.md](website.md) (the site); this page only puts them in order. The order matters: the
GitHub release must exist before the site change is pushed, because the site links to it.

## Steps

1. **Start clean and run the tests.** Be on an up-to-date `master` with a clean tree, then:

   ```sh
   cargo test --workspace
   ```

   If cargo is from Homebrew's rustup, put it on the path first:
   `export PATH=/opt/homebrew/opt/rustup/bin:$PATH`.

2. **Raise the version.** Change `version` under `[workspace.package]` in the root `Cargo.toml`
   (all crates share it), then run `cargo update -w` so `Cargo.lock` follows. The dmg name and the
   `Info.plist` version come from it.

3. **Check the signing setup.**

   ```sh
   security find-identity -v -p codesigning     # must list "Developer ID Application: Igor Yermakov (37FL6WYKC4)"
   xcrun notarytool history --keychain-profile keedex
   ```

   If `notarytool` says there is no keychain item, save the profile again with the one-time command
   in [packaging.md](packaging.md#signed-and-notarized-build).

4. **Build the signed, notarized dmg.**

   ```sh
   KEEDEX_SIGN_IDENTITY="Developer ID Application: Igor Yermakov (37FL6WYKC4)" \
   KEEDEX_NOTARY_PROFILE=keedex \
       scripts/package-macos.sh
   ```

   The script checks the pinned Skia archive (see
   [packaging.md](packaging.md#skia-binary-verification)), builds, signs, notarizes and staples the
   app and the dmg, and runs the Gatekeeper checks. It prints the dmg path, its size in bytes, its
   SHA-256, the architecture and the minimum macOS. Write down the SHA-256, and the size in decimal
   megabytes (bytes / 1,000,000, one decimal) for the site.

   The release Mac has both Mac targets (`rustup target list --installed` shows
   `aarch64-apple-darwin` and `x86_64-apple-darwin`), so the dmg is universal:
   `dist/Keedex-X.Y.Z-universal.dmg`.

5. **Commit the version and tag it.** Commit only `Cargo.toml` and `Cargo.lock`, push `master`, then
   tag and push the tag. Nothing in `site/` changed, so this push does not deploy the site.

   ```sh
   git add Cargo.toml Cargo.lock
   git commit -m "Version X.Y.Z"
   git push origin master
   git tag -a vX.Y.Z -m "Keedex X.Y.Z for macOS"
   git push origin vX.Y.Z
   ```

6. **Publish the GitHub release** with the dmg attached. Write the notes in a file outside the
   repository first (see "Release notes" below).

   ```sh
   gh release create vX.Y.Z dist/Keedex-X.Y.Z-universal.dmg \
       --verify-tag --title "Keedex X.Y.Z for macOS" --notes-file <notes-file>
   ```

7. **Check the public asset.** It must answer 200, and the checksum must match the one the build
   printed:

   ```sh
   curl -sL -o /tmp/k.dmg -w '%{http_code}\n' https://github.com/shingrus/keedex/releases/download/vX.Y.Z/Keedex-X.Y.Z-universal.dmg
   shasum -a 256 /tmp/k.dmg
   ```

8. **Update the site and the README.** Follow "What to update for a release" in
   [website.md](website.md#what-to-update-for-a-release): the DMG URL, version, size and SHA-256 on
   the home page, `/download/`, `site/llms.txt` and `README.md`, the feature lists, and `lastmod` in
   `site/sitemap.xml`.

   Every release also adds its release notes to the site:

   - A new entry at the top of `/releases/` (`site/releases/index.html`), with an anchor like
     `#vX-Y-Z` and the "Latest" badge moved to it. It has plain bullets of what is new since the
     previous release, each checked against the code.
   - The same release on the home page's "Release notes", which shows the latest 3: drop the
     oldest.
   - The list of versions in the `/releases/` meta description and `og:description`, and in the
     release notes line of `site/llms.txt`.

   The details are in [website.md](website.md#what-to-update-for-a-release). Then commit and push
   `master`. Workers Builds deploys keedex.app in about a minute.

9. **Check the deploy.** Run the checks in [website.md](website.md#after-a-deploy), including the
   DMG URL answering 200. Also open `/`, `/download/` and `/llms.txt` and confirm each shows the new
   version and checksum.

## Release notes

Follow the shape of the previous release (`gh release view vX.Y.Z --json body -q .body`). The
GitHub release notes and the release's entry on the site's `/releases/` page say the same things
about what is new:

- One line saying what Keedex is, with the version.
- **Download:** the dmg name, and how to install it (open it, drag Keedex to Applications).
- Requirements: a Mac with Apple silicon or Intel, macOS 11 or later.
- Signed with a Developer ID and notarized by Apple.
- Early software: keep a backup of your database.
- **New in X.Y.Z:** what changed, in plain words.
- **Not yet:** what is still missing.
- The SHA-256 of the dmg, in a code block.

## If something fails

- **Notarization rejected** (status `Invalid` or `Rejected`). The script prints Apple's log
  (`notarytool log`) and stops. Read the log, fix the cause and run the script again. Nothing has
  been published at this point.
- **Notarization times out** (status `In Progress`). This is not a failure; Apple is slow. The
  script stops and prints the submission id and the commands to follow it:
  `xcrun notarytool wait <id> --keychain-profile keedex` (or `xcrun notarytool info <id> ...`).
  The script has no resume step. When Apple says Accepted, run the script again, or raise
  `KEEDEX_NOTARY_TIMEOUT` (default `1h`) and run it again.
- **Never reuse a published tag.** If a bad release is already public, do not move the tag or
  replace the asset. Fix the problem and release the next patch version instead.
