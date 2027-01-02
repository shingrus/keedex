# Desktop plan and backlog

`[x]` is in master. `[ ]` is not. Checked against master `b74fcf7` on 2026-12-27; what landed since
is added up to `524fa6a` (2026-12-28). Released for Mac: 0.0.1 to 0.0.8. In master but not in 0.0.8:
no `.bak` files, the silent temporary files, the App Store work, notes as text, the wider left pane.
"Check" means the item was judged from a quick search of the code and needs a look before work
starts. Window (UI) tests are run only with the owner's approval, so "in master" means: built,
reviewed and unit tested, not always seen on screen by anyone but the owner.

## Build order (TASK.md)

- [x] 1. Format spike: KDBX read, write and round trip.
- [x] 2. Core and CLI: safe saving, merge on save, editing, attachments, writing commands.
- [ ] 3. Desktop for Windows and macOS. macOS is published (0.0.8). Windows is in master with an
      installer (`scripts/package-windows.ps1`), not published.
- [ ] 4. Android.
- [ ] 5. iOS. The read-only app (0.0.12) is on the App Store. Editing an entry is in
      master as 0.0.13, not released.

## Desktop: done

- [x] First run, unlock and create screens, small window, as in the mockups.
- [x] Main window: sidebar, list, entry view, as in the mockups.
- [x] Edit form: add, edit, custom fields, one-time code, group picker.
- [x] Saving with merge on save; recovery copies.
- [x] Recycle Bin: move, restore, delete for good, empty.
- [x] Automatic lock (idle, sleep), typing kept as a draft; Settings sheet with the idle time.
- [x] Clipboard: a copied secret is cleared after 30 seconds, on lock and on quit.
- [x] Keyboard layout badge and Caps Lock warning on master password fields.
- [x] macOS menu bar: Keedex, File, Edit, Window (the minimal one).
- [x] Keyboard: Enter copies the top match, copy chords in the list, arrows between sidebar and
      list, Cmd+F, Cmd+L, Cmd+S.
- [x] Databases menu on the unlock screen (the remembered databases).
- [x] macOS packaging script and DMG; releases 0.0.1 to 0.0.8; release notes on the site.

## Asked for by the owner

- [x] Delete asks first and names the entry; Edit and Delete are further apart.
- [x] Search always looks in the whole database (in the Recycle Bin or a group with searching
      off: in that place).
- [x] An entry that was deleted and restored is found by search right away.
- [x] Password generator: one dialog, opened by the dice next to Settings (Copy) and by the dice
      in the edit form (Accept); length slider, strength bar, eye.
- [x] Generator focus: on the round arrow when it opens; back to the field whose dice opened it
      when it closes. In master (`9977a5d`), pushed. Not checked in a window.
- [x] "Address" is called "URL" in the app.
- [x] "Address" in the website's entry picture is gone.
- [x] Sidebar icons in the text colour.
- [x] Double click on an entry copies its password, like Enter (first built as "opens it for
      editing", then changed on the owner's word). In local master `91843a0`.
- [x] Edit and Delete are labelled buttons under the "Changed" line, Delete first. In local
      master `91843a0`. Known: on a long entry they need a scroll (Cmd+E, Cmd+Backspace work).
      Old note: was on branch
      `feature/wonderful-tereshkova-557c04`, not reviewed, not merged; that session was stopped.
- [x] Clipboard clearing time in Settings (10, 30, 60, 90 seconds, saved in `settings.txt`);
      both settings are drop-down selects. In local master `1028369`.
- [x] Notices in the middle of the window, not at the bottom. In local master (`d98c82c`). Not
      checked in a window.
- [x] Group editing, step 1: add a group or subgroup and rename, typed in place. In local
      master `6a4be73`.
- [x] Group editing, step 2: delete a group (asks first, to the Recycle Bin) and restore it from
      the bin. In local master `b497373`. Not seen in a window by anyone but the owner.
- [ ] Decision: an entry or subgroup restored on its own out of a deleted group goes to the group
      it was in before an earlier move (older core behaviour, the CLI has it too).
- [x] After restoring the selected group, the sidebar does not scroll to its row.
- [x] Group editing, step 3: move a group from its right-click menu, by a click on where it goes.
  In master (`5ed8dd0`), pushed. Not checked in a window.
- [ ] With the Recycle Bin switched off, the old "Recycle Bin" group can be moved and moved into
  (needs a small vault change; not decided).
- [x] Group editing: a name the vault refuses should stay in the field, not be lost.
- [x] Self-test: the two auto-lock checks that failed on a busy machine are fixed
      (`crates/desktop/src/selftest/autolock.rs`). In local master `2441c0b`. Passed on a quiet
      machine; the busy case is not proven.
- [x] Self-test: one window scenario for group editing, Undo, the notice in the middle, File menu
      Save / Save As and the generator's focus. In master
      (`8272ef7`). Run once on 2026-12-24: passed, 59 checks.
- [x] Self-test: `selftest/menu.rs` still expects the File menu to hold only Lock and Close
      Window; the old menu scenario will fail until it is updated.
- [ ] Not checked in a window: File > Open… and Save As… through their panels, Shift+Cmd+O, the
      group right-click menu itself (the test calls the window's callbacks).
- [ ] One late automatic lock in a self-test run of the group editing branch (9.5 s where 4 s
      was set), cause not found.
- [x] Notes in the entry view as selectable text: a click gives the focus and selects, Cmd+C copies
      the selection, the button still copies the whole note. Asked for by the owner on 2026-12-27.
      In master. The menu window self-test passed on the branch (68 checks); selecting with the
      mouse was not tried in a window.
- [ ] Notes: Tab reaches notes that are off screen without scrolling to them.
- [ ] The menu self-test paused for 41 seconds before its check of Edit > Copy in the search box,
      cause not found.
- [x] Left pane: its edge can be dragged, the width is remembered, and it starts at 260 instead of
      224 (now a third of the window, see below); a double click on the edge resets it. Asked for by
      the owner on 2026-12-27. In master. Not checked in a window.
- [ ] Left pane and list: Cmd+Q in the middle of a drag of either edge does not save that width;
      the left pane at its narrowest (180): the line "Click a group. Esc cancels." may be cut.
- [x] The same for the list in the middle: its edge can be dragged, the width is remembered
      (240–520, start 310, now a third of the window, see below), a double click on the edge resets
      it; in a small window the list gives way before the sidebar. On branch `feature/list-width`,
      not merged. Not checked in a window.
- [ ] Notes editor: the owner asked about it; what is wanted is not yet said.
- [x] Undo the last move to the Recycle Bin: an Undo button on the notice (6 seconds), Cmd+Z does
      the same while it shows; entries and groups. In local master. Not checked in a window.
- [ ] Undo button: not in the Tab order; a click on the pill beside it goes to the row under it.
- [ ] Import from other password managers: 1Password (1PUX, CSV), Bitwarden (JSON, CSV),
      LastPass (CSV), Google Password Manager, Apple Passwords, Edge and Firefox (CSV), a generic
      CSV. The first-run screen shows the link, but it does nothing yet.
- [x] File menu: Open… (Cmd+O), Save (Cmd+S, the entry form), Save As… (Shift+Cmd+S, continues in
      the new file). Opening an entry's website moved to Shift+Cmd+O. In local master (`665f223`).
      Not checked in a window.
- [x] Save As: refuses when the old file changed and cannot be read at all (damaged, not busy),
      so it cannot rescue the open database then.
- [x] Save As: no "Saving…" indicator while it writes.
- [x] Sidebar and entry list each start at a third of the default window width (393 of 1180; in
      the smallest window 320 and 240). On `feature/ui-quick-batch`. Not checked in a window.
- [x] Unlock screen: the list of databases is above the password field, and Up and Down in the
      field move through it, Enter takes the highlighted one. On `feature/ui-quick-batch`. Not
      checked in a window.
- [ ] No self-test covers Up, Down and Enter in the unlock field, or the tooltips.
- [x] Tooltips with the shortcut on the lock and Settings buttons. The password generator's dice
      had no shortcut then; it has one now (Cmd+G, see Everyday use). On `feature/ui-quick-batch`. Not checked in a window.
- [x] The sidebar says "Saved" instead of "File unchanged". On `feature/ui-quick-batch`.
- [ ] File > Open… while a database is open: the question still talks about locking.
- [ ] Auto-lock window test against the final generator dialog (needs the owner's approval).
- [x] Idle lock: the pointer moving or resting over the window no longer resets the idle time;
      only keys, mouse buttons, scrolls (by more than nothing), touches and typed text do. The
      default is 3 minutes, and 3 minutes is a choice in Settings. On `fix/idle-lock`. Not checked
      in a window; the edited self-tests were not run.
- [ ] Idle lock: the site texts with the 3-minute default (`/security/`, `/mac/`) wait on
      `fix/idle-lock-site` for the release that has it (0.0.9 locks after 5 minutes).
- [ ] Idle lock: what is done in a file panel (Open, Save As, attach a file) does not count as
      activity, so a database can lock behind a panel that is in use for longer than the idle time.
- [ ] Idle lock: VoiceOver and Voice Control actions do not count as activity (only the toast's
      Undo does); someone working only through them is locked while at work.
- [ ] Idle lock: a key that is held or stuck (auto-repeat) keeps the database open. Decide
      whether repeats count.
- [x] Theme in Settings: System, Light, Dark; the title bar follows. Released in 0.0.8.
      Looked at by the owner on macOS ("looks right").
- [ ] Theme, small: on Windows a forced title bar can show the system's look until the window
      gets the focus again (never built or run there); file dialogs keep the system's look.

## Everyday use

- [x] A copy button on the password field of the edit form, new and existing entries: copies the
      current password while it stays masked. Built, not released.
- [x] The keyboard shortcuts are listed in Help > Shortcuts, and the buttons that have one show
      it in a tooltip. The password generator has one (Cmd+G, Ctrl+G). The first version of the
      list was in Settings; the owner removed it on 2026-12-30. Built, not released, not seen in a
      window.
- [ ] Keyboard shortcuts: the keys that copy the password, the username and the code are not in
      the dialog; the wording is the owner's to decide.
- [ ] Off macOS, Shortcuts is in the "⋯" menu of the main screen only (not on the unlock screen,
      not while the form is open).
- [ ] The rows of Help > Shortcuts scroll with the mouse or trackpad only, and on the unlock
      screen (a 620 px window) the last group is always below the fold.
- [x] Right-click menu on a group. Released in 0.0.5.
- [ ] Right-click menu on an entry.
- [x] Open the URL (Shift+Cmd+O) and delete (Cmd+Backspace) from the keyboard.
- [ ] Drag an entry onto a group to move it.
- [ ] Entry icons from the file: the tile in the list and the entry view shows the KeePass icon
      saved with the entry (standard or custom). Today the tile is the first letter or an icon
      guessed from the title and URL (`rows::tile_icon_of`). Never downloaded from a website.
      Asked for by the owner on 2026-12-27, after a look at MacPass. A picture first.
- [x] Drop a file on the entry view (or the open form) to attach it. Built, not released.
- [ ] Drop a file on a row of the list to attach it to that entry.
- [ ] A file dropped anywhere in the window is attached to the entry on view, also when it is let
      go over a list row or the sidebar: the system gives no position with the drop.
- [ ] An error about a dropped file starts with its full path, so a long path can hide the reason
      in the one-line toast.
- [ ] Duplicate an entry (the core has it, the window does not).
- [ ] Entry history: see earlier versions and restore one (the core keeps them).
- [ ] Sorting the list (title, changed date).
- [ ] Expiry date on an entry, with a mark on expired ones. Nothing in the window yet.

## Database

- [x] Change the master password from the window: File > Change master password… (password
      only, the key file stays). In local master (`bb0564c`). Checked in a window by its own
      self-test (75 checks).
- [ ] Change the key file from the window (add, replace, remove; the CLI has it).
- [x] `.bak` files are gone completely (`ba49c70`, pushed): no silent copy of the database is
      left beside it. Decided by the owner on 2026-12-27. The site's sentences about `.bak`
      change with the release that has it.
- [x] Helper files are really temporary and silent (`ccba2cf`, pushed; not seen in a window yet):
      what could not be saved at a lock or quit waits in Keedex's own folder, is merged back at
      the next unlock and deleted after the save; the lock files are in that folder too; a save
      removes temporary files older than a day. Decided by the owner on
      2026-12-27: a waiting copy that the current master password cannot open (changed on another
      device in between) is deleted without a message. Final: asking for the old password and a
      key kept inside the database were both discussed and turned down.
- [x] Waiting copies, second round: the CLI takes them in before it saves; changing the master
      password (app and CLI) takes them in first and refuses when one cannot be read.
- [x] When the master key was changed by another program, Keedex locks at once, keeps no copy under
      the old key, and the unlock screen says what was not saved.
- [ ] Waiting copies, left open: a copy is not found after its database was moved or renamed, and
      then stays in Keedex's own folder for good;
      "discard and lock" does not discard changes that came from a copy (they return at the next
      unlock).
- [ ] Waiting copies, left open: a damaged waiting copy can never be read, so changing the master
      password is refused for good; nothing in the app or the CLI removes such a copy.
- [ ] Waiting copies, left open: a copy that is written after the copies were taken in and before
      the save ends is lost. Found by review, not reproduced in a test.
- [x] `.bak` files that earlier versions already left on disk: Keedex leaves them alone (decided
      by the owner on 2026-12-27).
- [ ] Decide: a database protected by a key file alone gets a password by leaving "Current
      password" empty.
- [x] Windows: Open, Save As and Change master password are in a menu button (`64532f1`).
- [ ] Database settings: name, key derivation strength, Recycle Bin on or off.
- [ ] Export (CSV, a KDBX copy).
- [x] A key file that is missing, too large or not a file gives its own message on unlock.
- [ ] An empty key file on unlock. Check.

## Roadmap

- [ ] Share as a one-time link (the CLI has `share`; the window does not). To build: the "Share
      as one-time link" button in the entry view and the share dialog of the mockups (choose
      fields, expiry, one button creates and copies the link). Open point: the CLI shares one
      field per link, the mockup dialog several (password and username by default).
- [ ] Browser integration (plan approved 2026-12-25). The extension holds no passwords: it asks
      the running app, through a small helper, for the logins of the page's site only. Filling
      only on request (Shift+Cmd+L or the toolbar button), never by itself on page load.
  - [x] Step 1: the core matches entries to a web address (+ CLI `match`). In local master
        (`812c033`). Same site only on `https` pages; hosts like `a.wordpress.com` and
        `b.wordpress.com` count as one site, so step 2 asks before filling a same-site match.
  - [ ] For releases: refresh the built-in public suffix list (`cargo update -p psl`).
  - [x] Step 2: helper, the "Connect <browser> to Keedex?" question in the app, Chrome
        extension (also Brave, Edge, Chromium, Vivaldi). In master (`112a71c`). Tried by the owner
        in Chrome: connecting, filling from the toolbar button and filling after an unlock work.
        macOS and Linux only; no Browser section in the Mac App Store build or on Windows.
  - [ ] Step 2, open: Shift+Cmd+L does not arrive on the owner's Mac (cause not found; maybe a
        macOS Service holds the shortcut).
  - [ ] Step 2, never verified: the packaging script with the helper inside the app (never run),
        a real Windows build (lint shown clean by simulation only), the Settings "Browser"
        section and the connect question in a window test, browsers other than Chrome.
  - [ ] Step 2, small: mockups 13 and 13b do not show the Browser block of Settings. The
        extension is loaded unpacked; no Chrome Web Store listing yet.
  - [ ] Next (picture approved 2027-01-01): a Keedex icon inside the user name and password
        fields of a page. One click fills on a single exact match, otherwise the list opens
        under the field; same texts as the toolbar popup. The extension then runs on every
        page, so Chrome shows its "all websites" permission.
  - [ ] Then: Firefox.
  - [ ] Later, each its own step: saving new logins from the browser, one-time codes, Safari
        (Xcode packaging, Apple developer account), Chrome Web Store listing.
- [ ] Quick search with a global hotkey.
- [ ] Menu bar (tray) icon.
- [ ] Touch ID.
- [ ] Auto-type.
- [ ] Favourites and the "Weak or reused" report (drawn in the mockups, not built).
- [ ] Automatic updates.
- [x] Signing and notarization of the macOS app. All releases, 0.0.1 to 0.0.8.
- [ ] Publish the Windows client. The code and the installer are in master; the installer is not
      signed and nothing is released.
- [ ] Windows checks in CI: the workflow is only on the old branch `windows-client`, not merged.
- [ ] Linux. Selecting text with the mouse also puts it on the primary selection there, which our
      clipboard clearing does not reach: to be solved before the notes are selectable on Linux.

## iOS

The first, read-only app is in master and on GitHub: open one `.kdbx` from Files or the share
sheet, unlock with the master password, search, view an entry, copy user name, password and
one-time code. Version 0.0.11 (`a6901e5`) adds Face ID and Touch ID, tap to copy, and Settings with a
theme; released on the App Store (told by the owner on 2026-12-30). Version 0.0.12 (`2e48227`) opens
databases that need a key file; released on the App Store (told by the owner on 2027-01-01).

Asked for by the owner:

- [x] Show Keedex in the share sheet and "Open in" list for a `.kdbx` file, like other KeePass
      apps. In master since 0.0.9 (`afb0f2f`). Tried by the owner: works.
- [x] A "Privacy policy" link on the first and unlock screens (Apple requires it). 0.0.10.
- [ ] Maybe, iOS only: open a database from a shared link (Google Drive, Dropbox). Asked on
      2026-12-27. Open: what exactly is wanted (paste a link and download the file? keep it in
      sync?). It would be the app's first network call.

Left open by the review of the first app:

- [ ] The vault keeps the master password in Rust memory while unlocked (as on desktop, wiped at
      lock). A read-only open in `vault` would avoid it.
- [ ] No file size limit: the picker takes any file and reads it whole; above 2 GiB the binding
      traps. Needs a number.
- [ ] Key derivation may use up to 1 GiB, and iOS may kill the app before the error line shows.
      A lower limit on iPhone.
- [x] A database that needs a key file reported "Wrong password". It opens with its key file now
      ("Add key file" under the password field), and the line says "Wrong password or key file".
      Unit tests in Rust; tried in the Simulator, not on an iPhone.
- [ ] Place label: only iCloud Drive and Dropbox are told apart; the rest shows "Files". A copy kept
      from the share sheet also shows "Files", though it does not follow the original (the
      owner's choice on 2026-12-27).
- [ ] Stuck unlock: if a file provider hangs, the only way out is to leave the app. The same while
      a key file or a database is being picked: a hanging provider keeps the unlock screen's
      buttons disabled, and a lock does not release them.
- [ ] A lost bookmark silently returns to the first-run screen.

Next:

- [x] A tap anywhere on a field in the entry view copies its content, notes and URL too. The URL
      opens from its own icon. Tried in the Simulator; VoiceOver and very long values were not.
      In 0.0.11.
- [x] Face ID and Touch ID: asked once after the first unlock, a switch in Settings, the master
      password in this iPhone's Keychain. In 0.0.11. Tried in the Simulator, not on an iPhone.
- [x] Settings page with a theme: System, Light, Dark. In 0.0.11.
- [ ] Face ID, left open by the review: when its permission is refused later, the switch goes but the
      stored password stays; picking the same file again asks for the master password once more.
- [ ] A wrong, removed or changed key file with Face ID deletes a right stored password, so the
      master password has to be typed once more. As specified; decide whether to keep it.
- [ ] AutoFill (the system password extension).
- [ ] Editing and saving. In master as 0.0.13: title, user name, password, URL
      and notes of one entry, saved into the picked file with a safety copy meanwhile; what is
      being typed is kept encrypted over a lock; no "Edit" for a copy from the share sheet.
      Unit tests in Rust; tried in the Simulator on 2027-01-02. Not released; not tried on an
      iPhone, in iCloud Drive or Dropbox, nor with VoiceOver.
- [ ] Editing, open: typing kept over a lock replaces a value that another device changed
      meanwhile, without saying so (the newer value is in the history).
- [ ] Editing, open: an edit can lose against a version dated later by a device whose clock is
      ahead.
- [ ] Editing, open: typing is lost if it cannot be written before the iPhone's own lock (about
      10 seconds).
- [ ] Editing, open: an interrupted save is not finished if the file was renamed meanwhile (the
      copy stays in the app's folder).
- [ ] Editing, open: an entry that another device moved to the recycle bin is still saved into,
      in the bin, and nothing says so.
- [ ] Editing, open: typing for an entry deleted elsewhere can also be removed by opening another
      copy of the database with the same password in which the entry was deleted.
- [ ] Editing, open: the document role in `Info.plist` is still Viewer.
- [ ] Editing, open: the master password field has smart punctuation too.
- [ ] Editing, open: there are no Swift tests.
- [ ] Editing, left out: new entries, deleting, the password generator, groups, tags, custom
      fields, setting up a one-time code, attachments.
- [x] Key files: one is chosen for the database, remembered with it (where it is and its name,
      never its content) and read at every unlock. With or without a password. In 0.0.12. Unit tests in
      Rust; tried in the Simulator on 2026-12-30, with Face ID too. Not tried on an iPhone, with iCloud
      Drive or Dropbox, nor with VoiceOver. A key file that is deleted and put back has to be
      picked again.
- [ ] Groups and tags, several remembered databases.
- [ ] Idle auto-lock in the foreground.
- [x] Upload from the command line: `scripts/archive-ios.sh --upload` works.
- [ ] Privacy manifest: the `C617.1` reason for the Rust standard library's `fstat` is a reading,
      not a clear fit; the codes were not checked against Apple's page by hand.
- [ ] Before any release in France: the French encryption declaration.
- [ ] An iOS build in CI (there is no CI in master at all).

## Mac App Store

The sandboxed build exists (docs/packaging.md). Left:

- [x] winit uses private API (`_CGSMainConnectionID`, `_CGSSetWindowBackgroundBlurRadius`): an App
      Review risk. Done with stand-ins that do nothing, in the app (`crates/desktop/src/no_blur.rs`).
- [x] Apple Distribution signing and a provisioning profile.
- [x] The `.pkg` (docs/packaging.md, "App Store package").
- [x] Upload to App Store Connect. Done 2026-12-28: 0.0.9 validated, uploaded and processed (VALID)
      with `xcrun altool` and the App Store Connect API key.
- [ ] The `DT*` keys (`DTXcode`, `DTSDKName`, …) are not set in `Info.plist`; unknown whether App
      Store Connect needs them. The 0.0.9 upload passed validation and processing without them.
- [ ] Each upload needs a higher version: `CFBundleVersion` is the crate version, there is no
      separate build number.
- [x] The listing and the privacy label. Done 2026-12-28 for 0.0.9 (texts and screenshots in the
      private folder); the privacy label "Data Not Collected" and the review contact are entered by
      the owner. Free, every country except France and China mainland, manual release.
- [x] `ITSAppUsesNonExemptEncryption`.
- [x] "Save a copy…" in the sandbox cannot write beside the database: it falls back to the hidden
      container folder. Done: the sandboxed build asks where with the Save panel. Not yet tried in a
      sandboxed run.
- [ ] `~` labels in the sandbox show paths against the container, not the user's home. The "Save a
      copy" toast is affected too.
- [x] A real sandboxed run. Passed 2026-12-28: open through the Open panel, save in place, reopen
      after a restart through the bookmark.
- [ ] A crash mid-save leaves the replacement folder (and `.TemporaryItems` stays on external
      volumes).
- [ ] A moved database is opened by its old path although the bookmark found the new one.
- [ ] Xattrs and ACLs of the replaced file are not carried over.
- [ ] Idle time in the "Save a copy" panel counts toward the automatic lock. With a changed master
      key that lock keeps nothing, so the changes being saved can be lost. Decide whether the panel
      counts as activity.
- [ ] A lock while the "Save a copy" panel is up leaves the panel over the unlock screen, and its
      Save then writes nothing. Close the panel when the vault closes.
- [ ] The copy toast compares folders as text: the same folder spelled differently (`/private/var`
      and `/var`) says "in …" instead of "next to the database".
- [x] `ITSAppUsesNonExemptEncryption` is false: checked 2026-12-28. US: open source, standard
      algorithms, so no EAR paperwork. France needs a declaration to ANSSI for stored-data
      encryption, so the app is not offered in France. To add France: file the ANSSI declaration
      (at least a month ahead), then a version with `true` and Apple's compliance code.

## One-time codes (2FA)

Asked for by the owner on 2026-12-27. Checked in the code of master `a6ff9dc`, not in a window.

Works today:

- [x] Mac: see the code with the seconds left, copy it (button, and Cmd+T in the list), set it up,
      replace or remove it. Set-up is by pasting the secret key or an `otpauth://` address. The
      sidebar has a "Codes" list.
- [x] iPhone: see the code with the seconds left and copy it. Read-only.
- [x] Command line: `totp` prints the code; `add` and `edit` set it up.
- [x] Reads codes saved by KeePassXC, KeePass 2, KeeOtp and TrayTOTP, and Steam codes; SHA-1,
      SHA-256 and SHA-512, 1 to 10 digits, any period up to a day.

Asked for:

- [ ] Step 1, Mac: read a QR code from a picture (paste, drop or choose a file) in "Set up" of the
      edit form. A picture of the UI first. The image is never written to disk or sent anywhere.
- [ ] Step 2, Mac: import from Google Authenticator. Its "Export accounts" shows one or more QR
      codes with all accounts (`otpauth-migration://`, Google's own format). Read them all, then
      let the owner match each code to an entry or create a new one. Never replace a code that an
      entry already has without asking. Needs step 1. Say which codes were skipped.
- [ ] iPhone: scan a QR code with the camera. Needs editing on iOS first, and a camera permission
      (App Store privacy texts to be checked again).

Also missing (found by us, not asked for yet; the owner decides):

- [ ] Mac: scan a QR code straight from the screen, without a screenshot first. macOS asks for the
      screen recording permission.
- [ ] Copy the code from the list on iPhone. Today the entry must be opened first.
- [ ] After the password is copied, offer the code next, since most logins ask for it right after.
- [ ] Fill codes in the browser (also under Browser integration) and with iOS AutoFill.
- [ ] iPhone: a list of only the entries that have a code (the Mac has it).
- [ ] Import from other authenticator apps (Aegis, 2FAS, Ente Auth, Raivo and others). Their export
      formats are not checked yet. Codes inside 1Password and Bitwarden exports belong to the
      general import.
- [ ] Move a code out: show it as a QR code, to add it to another phone or app. It shows the secret,
      so it needs a clear step of its own.
- [ ] Counter-based codes (HOTP) are refused. Google Authenticator can hold them, so step 2 meets
      them.
- [ ] iPhone: a code that cannot be made shows only "Unavailable", with no reason.
- [ ] Codes are wrong when the device clock is wrong. Nothing tells the user.
- [ ] Recovery codes: no field of their own, people put them in the notes, where they are not hidden.
- [ ] Decide: say somewhere that a password and its code in one file is less safe than two separate
      places, or say nothing.
- [ ] Small: "Replace" in the Mac edit form has a QR icon but reads no QR code. Step 1 fixes it.

## Quality

- [ ] VoiceOver and full keyboard-only use, never tested by hand.
- [ ] Real lid close, screen lock, display sleep and user switch with auto-lock, never tested by
      hand.
- [ ] Languages other than English.
- [ ] Speed, from the code audit of 2026-12-28, not measured: the sidebar is built again on every
      selection.
- [ ] Speed, from the same audit, not measured: the one-time-code timer keeps running while the
      window is hidden.

## Decided against

- Countdown after a wrong password: it does not protect the file and slows the owner down.
