# How we develop Keedex

Rules for every Claude session that works in this repository. What the product is and how it is
built is in [TASK.md](TASK.md); what is left to do is in `docs/backlog.md`.

## Who does what

| Who | Model | Job |
|---|---|---|
| Main session | the session's own | Plans, draws pictures, writes briefs, reads the diff, runs the checks, asks about merges. Writes no code. |
| Build session | its own session, one per feature | Runs the build of one feature. Hands the coding and the review to subagents. |
| Coding subagent | **Sonnet** | Writes the code and its unit tests, and does the one fix round after the review. |
| Review subagent | **Opus** | Reviews the code. Writes no code. |

- Coding is done by Sonnet: not Opus, and not the main session's model.
- Code review is done by Opus.
- A session that only reads or searches may use a cheaper model.
- Releases (version, DMG, site, release notes) are the job of a separate release session. Other
  sessions do not start or offer them.

## Branches and worktrees

- Every coding subagent works on its own branch in its own git worktree, never in the main
  checkout, even when it works alone.
- Branch names are `<kind>/<name>`: `feature/<name>`, `fix/<name>`, `docs/<name>`,
  `seo/<YYYY-MM-DD>`. Never `claude/...`.
- Independent pieces run in parallel. Two writers never touch the same files.
- Nothing is merged into `master` and nothing is pushed without the owner's word for that merge
  or push. An earlier yes does not cover the next one.
- No attribution lines in commit messages or pull requests.

## How a feature goes

1. **Smallest useful version first.** Extras go to `docs/backlog.md`.
2. **Picture before a UI build.** Anything that adds or moves controls is drawn first (a real
   drawing, not ASCII) and built after a yes.
3. **Build** on a branch, by a build session. The brief names the files or area, what done looks
   like, and gives one fix round and one test pass.
4. **Opus review**, once, of the whole branch.
5. **One fix round** for its findings.
6. **The main session's own check**: the whole diff read, the gate run.
7. **The merge question** to the owner, with what was found, fixed, left open and never verified.

## Code review

- One independent Opus review of the whole branch diff before a merge to `master`. The reviewer
  gets the code and the brief, not the author's conclusion.
- For work on secrets, saving, locking or the file format, the reviewer is asked to try to break
  it.
- Findings are fixed in one round. Nothing is committed to `master` or deployed until they are
  fixed or the owner has accepted them.
- The main session then reads the whole change itself, not a sample of it. This is never
  delegated and never skipped.
- Tiny changes (wording, one menu item) may merge without the Opus review. Anything that touches
  saving, locking, secrets or the file format is never tiny.
- Review, tests and fixes run in parallel when they can.

## Tests

The gate, run by the coding subagent and again by the main session:

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p keedex-desktop --all-targets --features selftest -- -D warnings
cargo test --workspace --no-fail-fast
```

and `node --test` in `browser/extension` when the extension changed.

- **No window (UI) test without the owner's approval of that run.** This covers the window
  self-tests (`--features selftest -- --ignored`), launching the app and driving a browser, by
  any session or subagent. An approval covers one run. Ask first, naming the test and how long
  it takes. Otherwise report "window tests not run".
- Only the window or scenario a change touches is checked, never the whole suite, unless the
  owner asks for it.
- **Loop check.** Before a test run, review round or fix round, count the passes. On the second
  repeat of the same step, stop and tell the owner what was tried and why it did not converge.
- A failed or disagreeing window test is not rerun: report it.
- Tests use throwaway data only: never a real database, never the real settings folder
  (`~/Library/Application Support/Keedex/`), never a real browser profile, no network calls.

## Product rules

- Every user goal takes the fewest clicks. No extra steps, no hidden menus.
- No shortcut that makes the product worse. Auto-lock always locks; what was being typed is kept
  as a draft.
- Decrypted data lives only in Rust-side memory. The UI gets what is on screen and nothing more.
- All logic sits in `vault`.
- No secret in a command-line argument, a log or a file outside the database.
- Never overwrite a database file whose master key changed.
- The site uses black, white, grey and link blue only, and no JavaScript except Cloudflare Web
  Analytics. Every site or Cloudflare change updates `docs/website.md`.

## This repository is public

- Marketing, SEO and launch plans do not go into it.
- Private keys and signing material do not go into it.
- The local `.cargo/config.toml` path patch is never committed.
- The 1time.io repository is read-only from this project.

## Talking to the owner

- Short messages, one topic each.
- A question is asked with a question dialog, one decision per dialog, never inside a long text.
- Report faithfully: what passed, what failed, what was skipped, what was never tried.
