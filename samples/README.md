# Sample databases

Round-trip fixtures, one folder per client that wrote them. **Throwaway data only, never a
real database.** Run the tests with `cargo test -p kdbx`; the report and the files we saved
land in `target/roundtrip/`.

## Conventions

- Password `keedex-test`. For a different one, put it in `<name>.password`; for a database with
  a key file and no password, add an empty `<name>.nopassword`.
- Key file next to the database as `<name>.key` or `<name>.keyx`.
- Any `.kdbx` in `keepass2/`, `keepassxc/`, `strongbox/`, `keepassdx/` or `keeweb/` is picked up.
- `cargo run -p kdbx --example probe -- file.kdbx` tells which client wrote a file and what is
  in it.

## Downloaded fixtures

Most samples are test fixtures of other open-source projects; `SOURCES.md` lists where each came
from. They cover KeePass 2, KeePassXC, Strongbox (two small files) and KeeWeb. No public
KeePassDX sample was found, and KeePassDX has no command line to make one, so `keepassdx/` is
empty until someone saves a database from the app.

## KeePassXC (generated)

`scripts/make-keepassxc-samples.sh` rebuilds these with `keepassxc-cli`. `xml-rich.kdbx` is
KeePassXC's import of `xml-rich.xml`, which `scripts/make-xml-rich.py` writes.

## Samples made by hand (KeePassDX needed; richer Strongbox welcome)

Create one database per client, in the client's own UI, and save it into the matching folder.
Put in as much of this as the client offers:

1. Two or three nested groups; one group with notes, a custom icon and tags.
2. An entry with user name, password, URL, multi-line notes, and non-ASCII text somewhere.
3. Custom fields: one plain, one protected, one empty. Reorder them if the client allows.
4. A TOTP code set up the client's own way (secret `JBSWY3DPEHPK3PXP`).
5. Tags, including one with a space.
6. Two attachments on one entry (a text file and any binary file), and the same file attached
   to a second entry.
7. Edit one entry's password twice, so it has history. If possible, remove an attachment
   after the first edit so that only the history still holds it.
8. Entry extras: expiry date, custom icon, colours, auto-type rule for a window, a passkey if
   the client supports it.
9. Delete one entry to the recycle bin, and delete another permanently.
10. Database settings: name, description, default user name, a non-default history limit.
11. Anything specific to the client: plugins data in KeePass 2, Strongbox's favourites and
    pinned entries, KeePassDX templates.

Useful variants, each as its own file: KDBX 4 with Argon2 and ChaCha20; KDBX 3.1; password
plus key file.

After the tests run, open `target/roundtrip/<client>/<name>.kdbx` in the client that made the
sample and check that it opens and still shows everything.
