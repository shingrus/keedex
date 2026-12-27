# Keedex

Keedex is a free, open source password manager for KeePass databases, written in Rust. It's built to
be fast and light. The Mac app is a download of @@DMG_MB@@ MB, it doesn't use a web view or Electron, and search
runs in memory. Your passwords stay in one KDBX file that you own. Keep it on your disk or in any
synced folder, and open the same file in KeePass, KeePassXC or any other KeePass app.

Keedex is a working name and may change.

Website: <https://keedex.app>

## Status

Keedex 0.0.8 for macOS is released.

- Apple silicon only, macOS 11 or later.
- Signed with a Developer ID and notarized by Apple.
- Download: [Keedex-0.0.8-arm64.dmg](https://github.com/shingrus/keedex/releases/download/v0.0.8/Keedex-0.0.8-arm64.dmg)
  (release [v0.0.8](https://github.com/shingrus/keedex/releases/tag/v0.0.8)), or see
  <https://keedex.app/download/>.

The command-line tool works but is not released yet. Build it from source.

### What works in 0.0.8

- Create a database with a password. Open one with a password, a key file or both.
- Open KDBX 3.0, 3.1 and 4.x. Saving always writes KDBX 4.1, which needs KeePass 2.48 or later, or another app that reads KDBX 4.1.
- Groups and tags. Add, rename, move and delete groups in the sidebar, and restore a deleted one from the Recycle Bin.
- Search across the whole database (except the Recycle Bin). Return copies the password of the top match, and double-clicking an entry copies its password.
- A Mac menu bar, and the arrow keys move through the sidebar and the list.
- A theme choice in Settings: System (the default, which follows your Mac), Light or Dark.
- Open another database, or save the open one as a new file, with Open… and Save As… in the File menu.
- Change the master password with Change master password… in the File menu. A key file, if the database has one, stays the same.
- Add, edit and delete entries. Deleted entries go to the Recycle Bin, if the database has it turned on; the app asks before it moves one there.
- Undo the last move of an entry or a group to the Recycle Bin, with Undo in the notice or Cmd+Z, for a few seconds after the move.
- File attachments.
- One-time codes (TOTP), also live in the entry form.
- Password generator, with a length and character types you choose: from the main window, to copy a password, or in the entry form, for the password or a custom field.
- Password strength (Weak, Fair, Good or Strong) when you create a database or change its master password, and in the entry form. A stored password shows only the rating, not its length.
- Copied passwords are cleared from the clipboard after 30 seconds by default (10, 30, 60 or 90 seconds in Settings).
- Auto-lock.
- Master password fields show the keyboard layout and warn when Caps Lock is on. A shown master password is hidden again when you leave the app or the Mac locks, and the copy and cut shortcuts do nothing in it.
- If the file has changed on disk since you opened it, saving merges the changes entry by entry.

### Not yet

Windows and Intel Macs, a global hotkey, Touch ID, sharing as a one-time link in the desktop app,
browser fill, and more are planned. See the roadmap: <https://keedex.app/#roadmap>.

## Repository layout

| Path | What it is |
|---|---|
| `crates/kdbx` | The KDBX file format and crypto, read and write. The only crate that touches the KeePass library. |
| `crates/vault` | The data model and all logic: search, editing, merge, TOTP, password generator. |
| `crates/cli` | The `keedex` command-line tool, a thin shell over `vault` (package `keedex-cli`). |
| `crates/share` | Client for the [1time.io](https://1time.io) one-time secret protocol. |
| `crates/desktop` | The desktop app, a [Slint](https://slint.dev) shell over `vault` (package `keedex-desktop`). |
| `site/` | The static website for keedex.app. |
| `docs/` | Notes: [packaging](docs/packaging.md) and [website](docs/website.md). |
| `scripts/` | The macOS packaging script and helpers that make sample databases. |
| `samples/` | Throwaway test databases written by other KeePass apps and libraries, used by the round-trip tests. See [samples/README.md](samples/README.md). |
| `mockups/` | Design mockups of the screens. |
| `wrangler.jsonc` | Cloudflare config that serves `site/`. |

The rule behind the layout: the CLI and the desktop app hold no logic of their own. Everything about
the data is in `vault`.

## Building from source

You need a recent stable [Rust](https://rustup.rs) toolchain: 1.96 or later at the moment, because of
Slint and its dependencies. There is no pinned toolchain file. The first build needs network access to fetch
dependencies, including a pinned fork of `keepass-rs` from GitHub.

The desktop app is built and packaged on macOS. Other platforms are not tested yet.

```sh
# Build and run the desktop app (optionally pass a .kdbx file)
cargo run -p keedex-desktop -- [database.kdbx]

# Build and run the command-line tool
cargo run -p keedex-cli -- --help

# Run all tests
cargo test --workspace
```

Dependencies are built with optimisation even in debug builds, because key derivation is very slow
without it. The first build takes a few minutes.

To build the macOS app and `.dmg`, run `scripts/package-macos.sh`. By default it makes an ad-hoc signed
build for your own Mac. Developer ID signing and notarization are options; see
[docs/packaging.md](docs/packaging.md). The steps to publish a release are in
[docs/releasing.md](docs/releasing.md).

## Security

The desktop app makes no network connections. Its dependencies include no networking crate, and it
does not use the `share` crate. The one thing it can hand to the system is a web address from an
entry, which opens in your browser only when you ask.

More on what can be checked in the code, and the limits: <https://keedex.app/security/>.

To report a vulnerability, use GitHub's private vulnerability reporting on this repository: open the
Security tab and choose "Report a vulnerability". Please do not report it in a public issue.

## Contributing

Issues and pull requests are welcome on [GitHub](https://github.com/shingrus/keedex).

## Website

`site/` is the static site for keedex.app. [docs/website.md](docs/website.md) explains how it is
deployed.

## License

GPL-3.0-only. See [LICENSE](LICENSE).
