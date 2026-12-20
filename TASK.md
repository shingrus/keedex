# Keedex: task description

Keedex is a working name. Written 2026-12-20.

## What we are building

A KeePass-compatible password manager that:

- looks and feels as polished as 1Password,
- is very light and extremely fast,
- runs on Windows, macOS, Android, iOS and as a CLI,
- syncs without conflict files,
- shares an entry as a one-time [1time.io](https://1time.io) link.

Why there is room for it: no existing client covers all five platforms well, and the
Windows desktop choices (KeePass 2, KeePassXC) have dated interfaces. Design references
are Strongbox and KeePassium.

## Architecture (decided)

One Rust workspace:

| Crate | Job |
|---|---|
| `kdbx` | File format and crypto, read and write |
| `vault` | Data model, search, entry-level merge, TOTP, password generator |
| `share` | Client for the 1time.io protocol |
| `cli` | Thin binary over `vault` |
| `desktop` | Slint app for Windows and macOS |
| `ffi` (later) | UniFFI bindings for Kotlin and Swift |

Rules:

- **Decrypted data lives only in Rust-side memory.** The UI gets what is on screen and nothing more; copying a password happens on the Rust side.
- **All logic sits in `vault`.** CLI, desktop and mobile are shells with no logic of their own.
- **Desktop UI is Slint** (Rust-native, no web view), chosen for low memory and fast start.
- **Sync is the user's own `.kdbx` file plus an entry-level merge** on open and save. In version 1, Dropbox or iCloud are ordinary synced folders. Hosted storage for teams is a later paid add-on.
- **Mobile is native Kotlin and Swift shells** over the same core, because system autofill providers must be native.
- **`share` is a Rust port of the 1time crypto**, verified against test vectors from the canonical `frontend/src/lib/protocol.mjs` in the 1time.io repository (AES-256-GCM + HKDF-SHA256, key only in the URL fragment). Read that file; never edit the 1time.io repository from this project.

What makes it feel fast, beyond the toolkit:

- The app stays resident in the tray; a global hotkey opens quick search.
- The derived key is kept in the Secure Enclave or TPM and released by Touch ID or Windows Hello, so later unlocks skip key derivation.
- Search runs over an in-memory index.
- Attachments are decoded only when opened.

## Version 1 scope: desktop for Windows and macOS

In:

- Open, create and save KDBX 4 (read 3.1), with password and key file.
- Entries with groups, tags, custom fields, attachments and history.
- Search-first main screen, fully usable from the keyboard.
- Copy with clipboard auto-clear, password generator, TOTP codes.
- Auto-lock; unlock with Touch ID or Windows Hello.
- Share an entry or one field as a 1time link.
- Safe saving: atomic write, backup of the previous file, merge when the file changed on disk.
- Browser fill by speaking the KeePassXC browser-extension protocol.

Next (1.x): public CLI release, Auto-Type, passkeys, hardware keys, entry templates, import from 1Password and Bitwarden.

Later: Android, then iOS; built-in cloud connectors; hosted storage.

Out: plugins, KeeShare, KDBX older than 3.1.

## Screens

Six approved mockups are in [mockups/screens.html](mockups/screens.html). Layout and wording
are the reference; exact colours and spacing are not.

1. **First run:** drop area for a `.kdbx` file, "Open a database" and "Create a database", quiet import link, no account.
2. **Unlock:** file name, where it lives and when it changed, focused password field, biometric button.
3. **Main window:** three panes, no toolbar; sidebar with smart lists, groups, tags and a quiet sync line; list with search on top; read-first entry view with one "Share as one-time link" button.
4. **Edit form:** replaces the entry pane in place; new entries arrive with a generated password; saving writes the old version to history.
5. **Quick search:** global hotkey; Enter copies the top result's password; chords for username, code, one-time link and open.
6. **Share dialog:** choose fields (password and username on by default), expiry, one button creates and copies the link.

## Build order

1. Format spike (the first task, below).
2. Core and CLI.
3. Desktop for Windows and macOS.
4. Android.
5. iOS.

## First task: scaffold and format spike

Goal: prove the core can save KeePass files made by other clients without losing data.
Every client adds its own extras to the format, and a client that does not understand a
field may silently drop it on save.

1. **Verify before building**, and report findings with dates:
   - `keepass-rs` (`sseemayer/keepass-rs`, MIT): does it write KDBX 4.x, including tags, custom data, entry history, attachments and `DeletedObjects`, and does it preserve fields it does not understand?
   - Slint: current release, licence terms for an open-source app, status on Windows and macOS. No UI code yet; this only confirms the decision holds.
2. **Scaffold** a Cargo workspace with `kdbx`, `vault` and `cli`. Decide whether `kdbx` wraps `keepass-rs` or needs its own writer, and say why.
3. **Round-trip test harness.** For each sample database: open, add one entry, save, reopen, and compare everything else field by field with the original (groups, entries, custom fields, attachments, history, tags, TOTP settings, custom data, deleted objects, metadata). Any difference is a failure that names the lost or changed item.
   - Samples must come from real clients: KeePass 2, KeePassXC, Strongbox, KeePassDX. Use throwaway test data only, never a real database.
   - Where possible, confirm the saved file reopens in the client that made it.
4. **Minimal `cli` command** that opens a database and lists entries.

Done means: the workspace builds, the round-trip tests run, and there is a report per
source client of what survived and what was lost, with a recommendation: build on
`keepass-rs`, patch it, or write the writer ourselves.

## Not verified yet

- Whether `keepass-rs` writes KDBX 4 completely (as of 2026-12-19: 184 stars, last push 2026-12-14).
- Slint's current state; knowledge of it dates from mid-2026.
- The name: `keedex.app` and `keedex.io` showed no nameserver and GitHub had no repository of that name on 2026-12-19, but `keedex.com` is taken, and trademarks and app stores were not checked.
- The licence for this project is not chosen. Slint's free terms and the other clients (mostly GPL-3.0) both bear on it.
