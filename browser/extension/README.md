# Keedex for Chrome

Fills logins from the Keedex app on this computer.

- It stores no passwords. It asks the running app for the logins of the site in the address bar;
  only the site's address, without path or query, is sent to Keedex.
- It fills only when you ask (toolbar button or shortcut), never when a page loads, and never submits.
- A login saved for another host of the same site is filled only when you pick it.
- No network requests, no remote code, no analytics. The only thing it keeps is a random key that pairs it with the app.

## Load it

Needs Chrome 127 or newer (the version from which an extension can reopen its popup).

1. Open `chrome://extensions` and turn on **Developer mode**.
2. Press **Load unpacked** and choose this folder.
3. The id must be `oiokonpeaacicididojjmcliiicbjegn`.

## Turn it on in Keedex

Settings → **Browser integration**. The first time you use the extension, Keedex asks
"Connect Chrome to Keedex?".

## Shortcut

Shift+Cmd+L (Ctrl+Shift+L elsewhere). Chrome may leave it unassigned if something else has it:
set it at `chrome://extensions/shortcuts`.

## Not yet

Firefox, Safari, saving new logins, one-time codes, fields inside iframes (or inside a shadow root).

## Tests

`node --test` in this folder.
