# Browser integration

A browser extension (`browser/extension`) fills the logins of the page you are on from the
database that is open in Keedex. The browser starts the helper `keedex-browser-host`, which talks
to the running app over a local socket. macOS and Chromium browsers for now.
The Mac App Store build and Windows have no "Browser" section in Settings.

## Security model, in short

The full text is in the module docs of [`crates/browser-proto`](../crates/browser-proto/src/lib.rs)
(the protocol) and [`crates/desktop/src/browser/mod.rs`](../crates/desktop/src/browser/mod.rs).

1. Off until you switch it on in Settings.
2. The app listens on a Unix socket in its own folder and serves only your own user. The checks
   stop other users of the computer, web pages, other extensions, and a silent first connection
   by a program that has not tampered with the settings file.
3. The browser starts the helper only for the one extension that the manifest names.
4. Everything but the status and the question needs a key you allowed: "Connect … to Keedex?".
5. Only the key's hash is stored, in the settings file and never in the database.
6. Nothing about entries while the database is locked, or while the window does not show it.
7. Titles and user names only of the entries that match the page's address.
8. One password at a time, and only of an entry that matches the page it is asked for.
9. The page's address is the extension's word.
10. Nothing a browser asks counts as activity for the automatic lock.
11. After a question that did not end in "Connect" there is a pause in which nothing is asked
    (10 seconds, 1 minute, then 10 minutes).

**Not stopped: a program that runs as you.** It can write a pairing line into `settings.txt`
itself (pairings are plain lines), or stand between the helper and the app and learn the
browser's key. Such a program can also read the browser's profile and the screen.

A paired asker can name any site's address: the app cannot verify which tab is open. The
browser's name in the question is what the asker calls itself.

## Try it in a debug build

1. `cargo build --workspace` (the app looks for `keedex-browser-host` beside its own executable;
   building only `keedex-desktop` leaves it out, and Settings says the helper is missing).
2. In Chrome, open `chrome://extensions`, switch on "Developer mode", "Load unpacked", and pick
   `browser/extension`.
3. Start `target/debug/keedex-desktop`, open a database, and switch on "Browser integration" in
   Settings.
4. Open the extension on a login page, and answer "Connect" in Keedex.

A debug run writes the same files as the installed app (the settings, and the manifest in each
browser's `NativeMessagingHosts` folder). Switching the integration off removes the manifests.
