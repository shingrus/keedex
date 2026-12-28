//! The writing commands of the built binary: `add`, `edit`, `rm`, `rmdir`, `mkdir`, `mv`,
//! `passwd` and `share`. Each result is checked by reopening the database through the vault.
//!
//! Databases are made in a scratch directory under the system temp dir (nothing under
//! `samples/` is written). The secrets reach the binary through environment variables and piped
//! standard input, the two ways scripts have; the terminal prompts need a terminal and are not
//! run. `share` talks to a server on 127.0.0.1 inside this test process: no test makes a network
//! call to 1time.io or anywhere else.
//!
//! The cross-tool tests run KeePassXC's `keepassxc-cli`. Where it is not installed they print a
//! conspicuous `SKIPPED` banner and pass; set `KEEDEX_REQUIRE_KEEPASSXC=1` to make them fail
//! instead (as `crates/vault/tests/edit.rs` does).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use vault::{Credentials, EntryId, FieldRef, Filter, NewEntry, NewGroup, Vault};

const PASSWORD: &str = "keedex-test";

// ---- helpers -------------------------------------------------------------------------------

/// A scratch directory under the system temp dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("keedex-write-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, file: &str) -> PathBuf {
        self.0.join(file)
    }

    /// A database with the password `keedex-test`, holding what `fill` puts in it.
    fn database(&self, fill: impl FnOnce(&mut Vault)) -> PathBuf {
        let mut vault = Vault::create(&Credentials::password(PASSWORD), "Test").unwrap();
        fill(&mut vault);
        let path = self.path("db.kdbx");
        vault.save_as(&path).unwrap();
        path
    }

    fn empty_database(&self) -> PathBuf {
        self.database(|_| {})
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Every variable the binary reads, so that the test machine's environment cannot leak in.
const VARIABLES: &[&str] = &[
    "KEEDEX_PASSWORD",
    "KEEDEX_ENTRY_PASSWORD",
    "KEEDEX_ENTRY_TOTP",
    "KEEDEX_NEW_PASSWORD",
    "KEEDEX_SHARE_PASSPHRASE",
    "KEEDEX_TEST_SHARE_URL",
    "KEEDEX_PROTECTED_FIELD_1",
    "KEEDEX_PROTECTED_FIELD_2",
    "KEEDEX_PROTECTED_FIELD_3",
];

const SUITE: &str = "write";

/// Point every folder the binary could keep its own files in at a temporary one, so that no test
/// reaches the real folder, in a release build either (which does not read `KEEDEX_CONFIG_DIR`).
fn own_folders(command: &mut Command) {
    // Under `target`, one folder per suite, so that nothing piles up in the temp folder.
    let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("keedex-home-{SUITE}"));
    command
        .env("KEEDEX_CONFIG_DIR", base.join("own"))
        .env("HOME", &base)
        .env("XDG_CONFIG_HOME", base.join("config"));
}

/// The binary with the master password in the environment, standard input empty, and nothing
/// else set.
fn keedex(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_keedex"));
    own_folders(&mut command);
    command.args(args);
    for variable in VARIABLES {
        command.env_remove(variable);
    }
    command
        .env("KEEDEX_PASSWORD", PASSWORD)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn db(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// Run `keedex <command> <database> <rest...>` with these environment variables.
fn run(command: &str, database: &Path, rest: &[&str], env: &[(&str, &str)]) -> Output {
    let mut args = vec![command, db(database)];
    args.extend_from_slice(rest);
    let mut cmd = keedex(&args);
    for (name, value) in env {
        cmd.env(name, value);
    }
    cmd.output().unwrap()
}

/// Like [`run`], with `input` piped to standard input.
fn run_piped(
    command: &str,
    database: &Path,
    rest: &[&str],
    env: &[(&str, &str)],
    input: &str,
) -> Output {
    let mut args = vec![command, db(database)];
    args.extend_from_slice(rest);
    let mut cmd = keedex(&args);
    for (name, value) in env {
        cmd.env(name, value);
    }
    cmd.stdin(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn code(output: &Output) -> i32 {
    output.status.code().unwrap_or(-1)
}

/// The command succeeded; its standard output.
fn ok(output: &Output) -> String {
    assert_eq!(code(output), 0, "{}", text(&output.stderr));
    text(&output.stdout)
}

/// The command failed with `expected`; its standard error.
fn failed(output: &Output, expected: i32) -> String {
    assert_eq!(code(output), expected, "{}", text(&output.stderr));
    text(&output.stderr)
}

fn open(path: &Path) -> Vault {
    Vault::open(path, &Credentials::password(PASSWORD)).unwrap()
}

fn find(vault: &Vault, group: &[&str], title: &str) -> EntryId {
    let found: Vec<_> = vault
        .entries(Filter::All)
        .into_iter()
        .filter(|e| e.title == title && e.group_path == group)
        .collect();
    assert_eq!(found.len(), 1, "{group:?}/{title}: {found:?}");
    found[0].id
}

fn secret(vault: &Vault, id: EntryId, field: FieldRef) -> String {
    vault.reveal(id, &field).unwrap().expose().to_string()
}

fn custom(name: &str) -> FieldRef {
    FieldRef::Custom(name.to_string())
}

/// What no output may hold.
fn assert_clean(output: &Output, secrets: &[&str]) {
    let all = format!("{}{}", text(&output.stdout), text(&output.stderr));
    for secret in secrets {
        assert!(!all.contains(secret), "{secret} leaked:\n{all}");
    }
}

fn bytes(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

/// Every name in the scratch directory, hidden ones too, sorted.
fn names(scratch: &Scratch) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(&scratch.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// What a database called `db.kdbx` and nothing else looks like.
const ONLY: [&str; 1] = ["db.kdbx"];

// ---- add -----------------------------------------------------------------------------------

#[test]
fn add_makes_the_entry_with_everything_given_and_prints_its_id() {
    let scratch = Scratch::new("add");
    let database = scratch.empty_database();
    let before = bytes(&database);
    let output = run(
        "add",
        &database,
        &[
            "Work/Sub/Mail",
            "--create-groups",
            "--username",
            "me@example.com",
            "--url",
            "https://mail.example",
            "--notes",
            "two\nlines",
            "--tag",
            "a",
            "--tag",
            "b c",
            "--field",
            "Account=ACC-1=x",
            "--protected-field",
            "PIN",
            "--protected-field",
            "Recovery",
            "--totp",
        ],
        &[
            ("KEEDEX_ENTRY_PASSWORD", "env-pass-Zq1"),
            ("KEEDEX_PROTECTED_FIELD_1", "pin-Zq1"),
            ("KEEDEX_PROTECTED_FIELD_2", "recovery-Zq1"),
            ("KEEDEX_ENTRY_TOTP", "JBSWY3DPEHPK3PXP"),
        ],
    );
    let out = ok(&output);
    // The ID is all that is printed, and it names the entry that was made.
    let id: EntryId = out.trim_end().parse().unwrap();
    assert_eq!(out.lines().count(), 1, "{out}");
    assert_clean(
        &output,
        &[
            "env-pass-Zq1",
            "pin-Zq1",
            "recovery-Zq1",
            "JBSWY3DPEHPK3PXP",
        ],
    );

    let vault = open(&database);
    assert_eq!(find(&vault, &["Work", "Sub"], "Mail"), id);
    let view = vault.entry(id).unwrap();
    assert_eq!(view.summary.username, "me@example.com");
    assert_eq!(view.summary.url, "https://mail.example");
    assert_eq!(view.notes, "two\nlines");
    assert_eq!(view.summary.tags, ["a", "b c"]);
    assert!(view.summary.has_totp);
    assert_eq!(secret(&vault, id, FieldRef::Password), "env-pass-Zq1");
    let field = |name: &str| view.fields.iter().find(|f| f.name == name).unwrap();
    // The first `=` splits name from value; the field is not protected.
    assert_eq!(field("Account").value.as_deref(), Some("ACC-1=x"));
    assert!(!field("Account").protected);
    assert!(field("PIN").protected && field("PIN").value.is_none());
    assert_eq!(secret(&vault, id, custom("PIN")), "pin-Zq1");
    assert_eq!(secret(&vault, id, custom("Recovery")), "recovery-Zq1");
    assert!(vault.totp(id).unwrap().is_some());
    // Two groups were made, and saying so does not print a secret.
    let err = text(&output.stderr);
    assert!(err.contains("made the group `Work/Sub`"), "{err}");
    // No copy of the file it replaced was kept.
    assert_ne!(bytes(&database), before);
    assert_eq!(names(&scratch), ONLY);
}

#[test]
fn add_reads_the_secrets_from_standard_input_one_line_each_in_order() {
    let scratch = Scratch::new("add-stdin");
    let database = scratch.empty_database();
    let output = run_piped(
        "add",
        &database,
        &[
            "Mail",
            "--protected-field",
            "PIN",
            "--protected-field",
            "Other",
            "--totp",
        ],
        &[],
        "stdin-pass-Zq2\r\nstdin-pin-Zq2\nstdin-other with spaces\nJBSWY3DPEHPK3PXP\n",
    );
    let id: EntryId = ok(&output).trim_end().parse().unwrap();
    assert_clean(
        &output,
        &[
            "stdin-pass-Zq2",
            "stdin-pin-Zq2",
            "stdin-other",
            "JBSWY3DPEHPK3PXP",
        ],
    );
    let vault = open(&database);
    // A line feed, or a carriage return and a line feed, ends a line.
    assert_eq!(secret(&vault, id, FieldRef::Password), "stdin-pass-Zq2");
    assert_eq!(secret(&vault, id, custom("PIN")), "stdin-pin-Zq2");
    assert_eq!(
        secret(&vault, id, custom("Other")),
        "stdin-other with spaces"
    );
    assert!(vault.totp(id).unwrap().is_some());
}

#[test]
fn a_secret_that_has_its_variable_uses_up_no_line_of_standard_input() {
    let scratch = Scratch::new("add-mixed");
    let database = scratch.empty_database();
    // The password comes from the variable; the protected field is the first line.
    let output = run_piped(
        "add",
        &database,
        &["Mail", "--protected-field", "PIN"],
        &[("KEEDEX_ENTRY_PASSWORD", "from-env")],
        "from-stdin\n",
    );
    let id: EntryId = ok(&output).trim_end().parse().unwrap();
    let vault = open(&database);
    assert_eq!(secret(&vault, id, FieldRef::Password), "from-env");
    assert_eq!(secret(&vault, id, custom("PIN")), "from-stdin");
    // An empty variable is an empty password, not a missing one.
    let output = run(
        "add",
        &database,
        &["Empty"],
        &[("KEEDEX_ENTRY_PASSWORD", "")],
    );
    let id: EntryId = ok(&output).trim_end().parse().unwrap();
    assert_eq!(secret(&open(&database), id, FieldRef::Password), "");
}

#[test]
fn add_without_any_source_for_the_password_is_a_usage_error_and_writes_nothing() {
    let scratch = Scratch::new("add-nosource");
    let database = scratch.empty_database();
    let before = bytes(&database);
    // Standard input is empty and there is no variable.
    let err = failed(&run("add", &database, &["Mail"], &[]), 2);
    assert!(
        err.contains("KEEDEX_ENTRY_PASSWORD") && err.contains("the password of the entry"),
        "{err}"
    );
    assert_eq!(bytes(&database), before);
    // A protected field with nothing to read it from is the same.
    let err = failed(
        &run(
            "add",
            &database,
            &["Mail", "--empty-password", "--protected-field", "PIN"],
            &[],
        ),
        2,
    );
    assert!(err.contains("KEEDEX_PROTECTED_FIELD_1"), "{err}");
    assert_eq!(bytes(&database), before);
    // --empty-password makes an entry with no password, and reads nothing.
    let output = run(
        "add",
        &database,
        &["Mail", "--empty-password"],
        &[("KEEDEX_ENTRY_PASSWORD", "ignored-Zq3")],
    );
    let id: EntryId = ok(&output).trim_end().parse().unwrap();
    assert_eq!(secret(&open(&database), id, FieldRef::Password), "");
}

#[cfg(unix)]
#[test]
fn a_secret_variable_that_is_not_utf8_is_a_usage_error() {
    use std::os::unix::ffi::OsStrExt;
    let scratch = Scratch::new("add-badutf8");
    let database = scratch.empty_database();
    let before = bytes(&database);
    let args = ["add", db(&database), "Mail"];
    let mut cmd = keedex(&args);
    cmd.env(
        "KEEDEX_ENTRY_PASSWORD",
        std::ffi::OsStr::from_bytes(b"caf\xE9-Zq4"),
    );
    let output = cmd.output().unwrap();
    let err = failed(&output, 2);
    assert!(
        err.contains("KEEDEX_ENTRY_PASSWORD is not valid UTF-8"),
        "{err}"
    );
    assert!(!err.contains("Zq4"));
    assert_eq!(bytes(&database), before);
}

#[test]
fn add_refuses_a_title_the_group_has_unless_told_to_allow_it() {
    let scratch = Scratch::new("add-duplicate");
    let database = scratch.database(|v| {
        let root = v.groups().root.id;
        let work = v.add_group(root, NewGroup::new("Work")).unwrap();
        v.add_entry(work, NewEntry::new("Mail")).unwrap();
        v.add_entry(root, NewEntry::new("Mail")).unwrap();
    });
    let before = bytes(&database);
    let env = [("KEEDEX_ENTRY_PASSWORD", "x")];
    let output = run("add", &database, &["Work/Mail"], &env);
    let err = failed(&output, 1);
    assert!(
        err.contains("an entry titled `Mail` in `Work` already")
            && err.contains("--allow-duplicate"),
        "{err}"
    );
    let existing = open(&database);
    let id = find(&existing, &["Work"], "Mail");
    assert!(
        err.contains(&id.to_string()),
        "the existing entry is named: {err}"
    );
    assert!(output.stdout.is_empty());
    assert_eq!(bytes(&database), before, "a refused command writes nothing");
    // The same title in another group is no duplicate.
    ok(&run(
        "add",
        &database,
        &["Other Mail", "--empty-password"],
        &[],
    ));
    ok(&run(
        "add",
        &database,
        &["Work/Mail", "--allow-duplicate"],
        &env,
    ));
    let vault = open(&database);
    let mails: Vec<_> = vault
        .entries(Filter::All)
        .into_iter()
        .filter(|e| e.title == "Mail" && e.group_path == ["Work"])
        .collect();
    assert_eq!(mails.len(), 2);
}

#[test]
fn add_to_a_group_that_does_not_exist_needs_create_groups() {
    let scratch = Scratch::new("add-groups");
    let database = scratch.database(|v| {
        let root = v.groups().root.id;
        v.add_group(root, NewGroup::new("Work")).unwrap();
    });
    let before = bytes(&database);
    let env = [("KEEDEX_ENTRY_PASSWORD", "x")];
    let output = run("add", &database, &["Work/Missing/Mail"], &env);
    let err = failed(&output, 5);
    assert!(
        err.contains("no group `Work/Missing`") && err.contains("--create-groups"),
        "{err}"
    );
    assert_eq!(bytes(&database), before);
    // With the option the missing group is made, below the one that exists.
    ok(&run(
        "add",
        &database,
        &["Work/Missing/Mail", "--create-groups"],
        &env,
    ));
    let vault = open(&database);
    find(&vault, &["Work", "Missing"], "Mail");
    // A title that is empty is refused.
    failed(&run("add", &database, &["Work/"], &env), 2);
}

#[test]
fn add_generates_a_password_and_prints_it_only_when_asked() {
    let scratch = Scratch::new("add-generate");
    let database = scratch.empty_database();
    let output = run("add", &database, &["One", "--generate"], &[]);
    let id: EntryId = ok(&output).trim_end().parse().unwrap();
    assert!(output.stderr.is_empty(), "{}", text(&output.stderr));
    let vault = open(&database);
    let generated = secret(&vault, id, FieldRef::Password);
    assert_eq!(generated.chars().count(), 20, "the default policy");
    assert_clean(&output, &[&generated]);

    let output = run("add", &database, &["Two", "--generate=33", "--show"], &[]);
    let out = ok(&output);
    let mut lines = out.lines();
    let id: EntryId = lines.next().unwrap().parse().unwrap();
    let shown = lines.next().unwrap().to_string();
    assert!(lines.next().is_none(), "{out}");
    let vault = open(&database);
    assert_eq!(shown.chars().count(), 33);
    assert_eq!(secret(&vault, id, FieldRef::Password), shown);

    // A length the generator cannot do is a usage error.
    let before = bytes(&database);
    failed(&run("add", &database, &["Three", "--generate=0"], &[]), 2);
    failed(
        &run("add", &database, &["Three", "--generate=100000"], &[]),
        2,
    );
    assert_eq!(bytes(&database), before);
}

#[test]
fn text_a_database_cannot_hold_is_refused_naming_the_input() {
    let scratch = Scratch::new("add-badtext");
    let database = scratch.empty_database();
    let before = bytes(&database);
    let env = [("KEEDEX_ENTRY_PASSWORD", "x")];
    let err = failed(
        &run(
            "add",
            &database,
            &["Mail", "--notes", "bad\u{1}notes"],
            &env,
        ),
        2,
    );
    assert!(
        err.starts_with("keedex: --notes holds a character a database cannot store"),
        "{err}"
    );
    let err = failed(
        &run("add", &database, &["Mail", "--username", "bad\u{7}"], &env),
        2,
    );
    assert!(err.contains("--username holds"), "{err}");
    let err = failed(&run("add", &database, &["Mail\u{2}"], &env), 2);
    assert!(err.contains("the title holds"), "{err}");
    // A secret is named, never shown.
    let output = run(
        "add",
        &database,
        &["Mail"],
        &[("KEEDEX_ENTRY_PASSWORD", "pa\u{1}ss-Zq5")],
    );
    let err = failed(&output, 2);
    assert!(
        err.contains("the password holds a character a database cannot store"),
        "{err}"
    );
    assert_clean(&output, &["ss-Zq5", "pa\u{1}"]);
    let output = run(
        "add",
        &database,
        &["Mail", "--totp"],
        &[
            ("KEEDEX_ENTRY_PASSWORD", "x"),
            ("KEEDEX_ENTRY_TOTP", "not base32 at all!"),
        ],
    );
    let err = failed(&output, 2);
    assert!(
        err.contains("the one-time password cannot be used"),
        "{err}"
    );
    assert_clean(&output, &["not base32"]);
    // A field name the vault reserves.
    let err = failed(
        &run("add", &database, &["Mail", "--field", "otp=1"], &env),
        2,
    );
    assert!(
        err.contains("cannot use `otp` as the name of a custom field"),
        "{err}"
    );
    let err = failed(
        &run("add", &database, &["Mail", "--field", "Title=1"], &env),
        2,
    );
    assert!(err.contains("`Title`"), "{err}");
    assert_eq!(
        bytes(&database),
        before,
        "nothing was written by any of them"
    );
}

#[test]
fn a_database_with_a_very_long_name_saves() {
    let scratch = Scratch::new("long-name");
    let long = format!("{}.kdbx", "a".repeat(248));
    let path = scratch.path(&long);
    let mut vault = Vault::create(&Credentials::password(PASSWORD), "Long").unwrap();
    vault.save_as(&path).unwrap();
    let before = bytes(&path);
    let output = run("add", &path, &["Mail", "--empty-password"], &[]);
    let id: EntryId = ok(&output).trim_end().parse().unwrap();
    assert_eq!(text(&output.stderr), "");
    assert_ne!(bytes(&path), before);
    assert!(open(&path).entry(id).is_ok());
    // The database and nothing else.
    assert_eq!(names(&scratch), [long]);
}

#[test]
fn the_backup_options_are_gone() {
    let scratch = Scratch::new("removed-options");
    let database = scratch.empty_database();
    let before = bytes(&database);
    for (command, args) in [
        ("add", &["Mail", "--empty-password", "--no-backup"][..]),
        ("passwd", &["--no-backup"][..]),
        ("passwd", &["--delete-backup"][..]),
    ] {
        let output = run(command, &database, args, &[("KEEDEX_NEW_PASSWORD", "x")]);
        failed(&output, 2);
        assert_eq!(bytes(&database), before, "{command} {args:?}");
    }
}

#[test]
fn a_wrong_password_writes_nothing() {
    let scratch = Scratch::new("wrongpass");
    let database = scratch.empty_database();
    let before = bytes(&database);
    let mut cmd = keedex(&["add", db(&database), "Mail", "--empty-password"]);
    cmd.env("KEEDEX_PASSWORD", "not-the-password");
    let output = cmd.output().unwrap();
    let err = failed(&output, 3);
    assert!(err.contains("wrong password"));
    assert_eq!(bytes(&database), before);
}

// ---- edit ----------------------------------------------------------------------------------

/// A database with `Work/Mail` (every kind of field) and the group `Other`.
fn database_with_mail(scratch: &Scratch) -> (PathBuf, EntryId) {
    let mut id = None;
    let database = scratch.database(|v| {
        let root = v.groups().root.id;
        let work = v.add_group(root, NewGroup::new("Work")).unwrap();
        v.add_group(root, NewGroup::new("Other")).unwrap();
        id = Some(
            v.add_entry(
                work,
                NewEntry::new("Mail")
                    .with_user_name("old-user")
                    .with_password("old-pass-Zq6")
                    .with_url("https://old")
                    .with_notes("old notes")
                    .with_tags(["x", "y"])
                    .with_field(vault::NewField::new("Plain", "p1", false))
                    .with_field(vault::NewField::new("Gone", "g1", false))
                    .with_field(vault::NewField::new("PIN", "old-pin-Zq6", true))
                    .with_totp("JBSWY3DPEHPK3PXP"),
            )
            .unwrap(),
        );
    });
    (database, id.unwrap())
}

#[test]
fn edit_changes_what_it_is_given_in_one_edit() {
    let scratch = Scratch::new("edit");
    let (database, id) = database_with_mail(&scratch);
    let history_before = open(&database).entry(id).unwrap().history.len();
    let output = run(
        "edit",
        &database,
        &[
            "Work/Mail",
            "--title",
            "Mail 2",
            "--username",
            "new-user",
            "--url",
            "https://new",
            "--notes",
            "new notes",
            "--tag",
            "t1",
            "--tag",
            "t2",
            "--field",
            "Plain=p2",
            "--field",
            "Added=a1",
            "--protected-field",
            "PIN",
            "--remove-field",
            "Gone",
            "--password",
            "--move-to",
            "Other",
        ],
        &[
            ("KEEDEX_ENTRY_PASSWORD", "new-pass-Zq6"),
            ("KEEDEX_PROTECTED_FIELD_1", "new-pin-Zq6"),
        ],
    );
    assert_eq!(ok(&output), "changed\n");
    assert_clean(&output, &["new-pass-Zq6", "new-pin-Zq6", "old-pass-Zq6"]);
    let vault = open(&database);
    assert_eq!(find(&vault, &["Other"], "Mail 2"), id, "the same entry");
    let view = vault.entry(id).unwrap();
    assert_eq!(view.summary.username, "new-user");
    assert_eq!(view.summary.url, "https://new");
    assert_eq!(view.notes, "new notes");
    assert_eq!(view.summary.tags, ["t1", "t2"]);
    let names: Vec<_> = view.fields.iter().map(|f| f.name.as_str()).collect();
    assert!(
        names.contains(&"Added") && !names.contains(&"Gone"),
        "{names:?}"
    );
    assert_eq!(secret(&vault, id, custom("Plain")), "p2");
    assert_eq!(secret(&vault, id, custom("PIN")), "new-pin-Zq6");
    assert_eq!(secret(&vault, id, FieldRef::Password), "new-pass-Zq6");
    // The one invocation is one edit: one more version of the entry in its history.
    assert_eq!(view.history.len(), history_before + 1);
    // The old version is the old content.
    assert_eq!(
        vault
            .reveal_history(id, 0, &FieldRef::Password)
            .unwrap()
            .expose(),
        "old-pass-Zq6"
    );
    // The totp it was not asked to change is as it was.
    assert!(view.summary.has_totp);
}

#[test]
fn edit_that_changes_nothing_says_so_and_does_not_save() {
    let scratch = Scratch::new("edit-nothing");
    let (database, _) = database_with_mail(&scratch);
    let before = bytes(&database);
    let output = run(
        "edit",
        &database,
        &[
            "Work/Mail",
            "--username",
            "old-user",
            "--url",
            "https://old",
            "--tag",
            "x",
            "--tag",
            "y",
            "--field",
            "Plain=p1",
            "--move-to",
            "Work",
            "--title",
            "Mail",
        ],
        &[],
    );
    assert_eq!(ok(&output), "nothing changed; the database was not saved\n");
    assert_eq!(bytes(&database), before);
    // An invocation with no option at all is a mistake, not a no-op.
    let err = failed(&run("edit", &database, &["Work/Mail"], &[]), 2);
    assert!(err.contains("nothing to change"), "{err}");
    assert_eq!(bytes(&database), before);
}

#[test]
fn edit_password_is_a_flag_and_generate_changes_it_to_a_new_one() {
    let scratch = Scratch::new("edit-password");
    let (database, id) = database_with_mail(&scratch);
    // From standard input.
    let output = run_piped(
        "edit",
        &database,
        &["Work/Mail", "--password"],
        &[],
        "piped-Zq7\n",
    );
    assert_eq!(ok(&output), "changed\n");
    assert_clean(&output, &["piped-Zq7"]);
    assert_eq!(
        secret(&open(&database), id, FieldRef::Password),
        "piped-Zq7"
    );
    // The same value again: nothing changed.
    let output = run_piped(
        "edit",
        &database,
        &["Work/Mail", "--password"],
        &[],
        "piped-Zq7\n",
    );
    assert!(ok(&output).starts_with("nothing changed"));
    // A password that is not given, as an argument, is a usage error: the value is a stray one.
    failed(
        &run(
            "edit",
            &database,
            &["Work/Mail", "--password", "oops-Zq7"],
            &[],
        ),
        2,
    );
    // Generated, and shown only when asked.
    let output = run("edit", &database, &["Work/Mail", "--generate=40"], &[]);
    assert_eq!(ok(&output), "changed\n");
    let generated = secret(&open(&database), id, FieldRef::Password);
    assert_eq!(generated.chars().count(), 40);
    assert_clean(&output, &[&generated]);
    let output = run(
        "edit",
        &database,
        &["Work/Mail", "--generate", "--show"],
        &[],
    );
    let out = ok(&output);
    let (first, shown) = out.split_once('\n').unwrap();
    assert_eq!(first, "changed");
    assert_eq!(
        shown.trim_end(),
        secret(&open(&database), id, FieldRef::Password)
    );
}

#[test]
fn edit_sets_and_clears_the_one_time_password_and_the_tags() {
    let scratch = Scratch::new("edit-totp");
    let (database, id) = database_with_mail(&scratch);
    assert_eq!(
        ok(&run(
            "edit",
            &database,
            &["Work/Mail", "--no-totp", "--no-tags"],
            &[]
        )),
        "changed\n"
    );
    let view = open(&database).entry(id).unwrap();
    assert!(!view.summary.has_totp);
    assert!(view.summary.tags.is_empty());
    let output = run(
        "edit",
        &database,
        &["Work/Mail", "--totp"],
        &[("KEEDEX_ENTRY_TOTP", "GEZDGNBVGY3TQOJQ")],
    );
    assert_eq!(ok(&output), "changed\n");
    assert_clean(&output, &["GEZDGNBVGY3TQOJQ"]);
    let vault = open(&database);
    assert!(vault.entry(id).unwrap().summary.has_totp);
    assert!(vault.totp(id).unwrap().is_some());
    // A value the reader cannot use is refused and nothing is written.
    let before = bytes(&database);
    let err = failed(
        &run(
            "edit",
            &database,
            &["Work/Mail", "--totp"],
            &[("KEEDEX_ENTRY_TOTP", "!!")],
        ),
        2,
    );
    assert!(
        err.contains("the one-time password cannot be used"),
        "{err}"
    );
    assert_eq!(bytes(&database), before);
}

#[test]
fn edit_refuses_what_the_vault_refuses_and_writes_nothing() {
    let scratch = Scratch::new("edit-refused");
    let (database, id) = database_with_mail(&scratch);
    let before = bytes(&database);
    let err = failed(
        &run(
            "edit",
            &database,
            &["Work/Mail", "--remove-field", "Nope"],
            &[],
        ),
        5,
    );
    assert!(err.contains("no such field"), "{err}");
    let err = failed(
        &run(
            "edit",
            &database,
            &["Work/Mail", "--remove-field", "Title"],
            &[],
        ),
        2,
    );
    assert!(err.contains("`Title`"), "{err}");
    failed(
        &run(
            "edit",
            &database,
            &["Work/Mail", "--move-to", "Nowhere"],
            &[],
        ),
        5,
    );
    failed(
        &run("edit", &database, &["Work/Nothing", "--title", "x"], &[]),
        5,
    );
    let err = failed(
        &run("edit", &database, &["Work/Mail", "--notes", "a\u{1}b"], &[]),
        2,
    );
    assert!(err.contains("--notes holds"), "{err}");
    assert_eq!(bytes(&database), before);
    // By ID, as `show` takes it.
    ok(&run(
        "edit",
        &database,
        &[&id.to_string(), "--username", "by-id"],
        &[],
    ));
    assert_eq!(open(&database).entry(id).unwrap().summary.username, "by-id");
}

#[test]
fn edit_refuses_a_title_or_a_move_that_makes_a_duplicate() {
    let scratch = Scratch::new("edit-duplicate");
    let database = scratch.database(|v| {
        let root = v.groups().root.id;
        let work = v.add_group(root, NewGroup::new("Work")).unwrap();
        let other = v.add_group(root, NewGroup::new("Other")).unwrap();
        v.add_entry(work, NewEntry::new("Mail")).unwrap();
        v.add_entry(work, NewEntry::new("Chat")).unwrap();
        v.add_entry(other, NewEntry::new("Mail")).unwrap();
    });
    let before = bytes(&database);
    let err = failed(
        &run("edit", &database, &["Work/Chat", "--title", "Mail"], &[]),
        1,
    );
    assert!(err.contains("`Mail` in `Work` already"), "{err}");
    let err = failed(&run("mv", &database, &["Other/Mail", "Work"], &[]), 1);
    assert!(err.contains("`Mail` in `Work` already"), "{err}");
    assert_eq!(bytes(&database), before);
    ok(&run(
        "edit",
        &database,
        &["Work/Chat", "--title", "Mail", "--allow-duplicate"],
        &[],
    ));
    ok(&run(
        "mv",
        &database,
        &["Other/Mail", "Work", "--allow-duplicate"],
        &[],
    ));
    let vault = open(&database);
    let in_work = vault
        .entries(Filter::All)
        .into_iter()
        .filter(|e| e.group_path == ["Work"] && e.title == "Mail")
        .count();
    assert_eq!(in_work, 3);
}

// ---- rm, rmdir, mkdir, mv ------------------------------------------------------------------

#[test]
fn rm_recycles_and_a_second_rm_deletes_for_good() {
    let scratch = Scratch::new("rm");
    let (database, id) = database_with_mail(&scratch);
    assert_eq!(
        ok(&run("rm", &database, &["Work/Mail"], &[])),
        "moved to the recycle bin\n"
    );
    let vault = open(&database);
    let bin = vault.recycle_bin().expect("the bin was made");
    let in_bin: Vec<_> = vault.entries(Filter::InGroup(bin));
    assert_eq!(in_bin.len(), 1);
    assert_eq!(in_bin[0].id, id);
    assert!(
        vault.entries(Filter::All).is_empty(),
        "it is not listed any more"
    );
    // In the bin it has no path: it is named by its ID, and it goes for good only when that is
    // asked for.
    failed(&run("rm", &database, &["Work/Mail"], &[]), 5);
    let before = bytes(&database);
    let err = failed(&run("rm", &database, &[&id.to_string()], &[]), 2);
    assert!(
        err.contains("recycle bin already") && err.contains("--permanent"),
        "{err}"
    );
    assert_eq!(bytes(&database), before, "nothing was deleted");
    assert!(open(&database).entry(id).is_ok());
    let output = run("rm", &database, &[&id.to_string(), "--permanent"], &[]);
    assert_eq!(ok(&output), "deleted permanently\n");
    assert!(output.stderr.is_empty(), "{}", text(&output.stderr));
    let vault = open(&database);
    assert!(vault.entry(id).is_err());
    assert!(
        vault
            .entries(Filter::InGroup(vault.recycle_bin().unwrap()))
            .is_empty()
    );
}

#[test]
fn rm_permanent_deletes_at_once_and_a_missing_entry_is_not_found() {
    let scratch = Scratch::new("rm-permanent");
    let (database, id) = database_with_mail(&scratch);
    let before = bytes(&database);
    failed(&run("rm", &database, &["Work/Nothing"], &[]), 5);
    assert_eq!(bytes(&database), before);
    assert_eq!(
        ok(&run("rm", &database, &["Work/Mail", "--permanent"], &[])),
        "deleted permanently\n"
    );
    let vault = open(&database);
    assert!(vault.entry(id).is_err());
    assert!(vault.recycle_bin().is_none(), "nothing was recycled");
}

#[test]
fn mkdir_makes_a_group_and_prints_its_id_and_p_makes_the_parents() {
    let scratch = Scratch::new("mkdir");
    let database = scratch.empty_database();
    let before = bytes(&database);
    // The parent has to exist.
    let err = failed(&run("mkdir", &database, &["A/B"], &[]), 5);
    assert!(err.contains("no group `A`"), "{err}");
    assert_eq!(bytes(&database), before);
    let out = ok(&run("mkdir", &database, &["A"], &[]));
    let id: vault::GroupId = out.trim_end().parse().unwrap();
    let vault = open(&database);
    assert_eq!(vault.group(id).unwrap().name, "A");
    // The group exists already: refused, unless -p.
    let err = failed(&run("mkdir", &database, &["A"], &[]), 1);
    assert!(err.contains("exists already"), "{err}");
    let saved = bytes(&database);
    let output = run("mkdir", &database, &["-p", "A"], &[]);
    assert_eq!(
        ok(&output).trim_end().parse::<vault::GroupId>().unwrap(),
        id
    );
    assert_eq!(bytes(&database), saved, "nothing changed, nothing saved");
    // -p makes everything that is missing.
    let out = ok(&run("mkdir", &database, &["-p", "A/B/C"], &[]));
    let deep: vault::GroupId = out.trim_end().parse().unwrap();
    let vault = open(&database);
    assert_eq!(vault.group(deep).unwrap().path, ["A", "B", "C"]);
    // A `/` inside a name is written the way `list` prints it.
    let out = ok(&run("mkdir", &database, &["A/with\\/slash"], &[]));
    let slashed: vault::GroupId = out.trim_end().parse().unwrap();
    assert_eq!(
        open(&database).group(slashed).unwrap().path,
        ["A", "with/slash"]
    );
    // The top group has been there from the start.
    failed(&run("mkdir", &database, &["/"], &[]), 1);
}

#[test]
fn rmdir_recycles_a_group_with_what_is_in_it_or_deletes_it_for_good() {
    let scratch = Scratch::new("rmdir");
    let (database, id) = database_with_mail(&scratch);
    assert_eq!(
        ok(&run("rmdir", &database, &["Work"], &[])),
        "moved to the recycle bin\n"
    );
    let vault = open(&database);
    assert!(vault.entries(Filter::All).is_empty());
    let bin = vault.recycle_bin().unwrap();
    assert_eq!(vault.entries(Filter::InGroupDeep(bin)).len(), 1);
    assert!(vault.entry(id).is_ok());
    // `Other` for good, and the top group cannot go.
    assert_eq!(
        ok(&run("rmdir", &database, &["Other", "--permanent"], &[])),
        "deleted permanently\n"
    );
    failed(&run("rmdir", &database, &["Other"], &[]), 5);
    let before = bytes(&database);
    let err = failed(&run("rmdir", &database, &["/"], &[]), 2);
    assert!(err.contains("root group cannot be deleted"), "{err}");
    assert_eq!(bytes(&database), before);
}

#[test]
fn mv_moves_an_entry_to_a_group_by_path_or_id() {
    let scratch = Scratch::new("mv");
    let (database, id) = database_with_mail(&scratch);
    assert_eq!(
        ok(&run("mv", &database, &["Work/Mail", "Other"], &[])),
        "moved to `Other`\n"
    );
    let vault = open(&database);
    assert_eq!(find(&vault, &["Other"], "Mail"), id);
    // Where it is already: nothing changed, nothing saved.
    let before = bytes(&database);
    assert_eq!(
        ok(&run("mv", &database, &["Other/Mail", "Other"], &[])),
        "nothing changed; the entry is there already\n"
    );
    assert_eq!(bytes(&database), before);
    // To the top group, and by a group's ID.
    assert_eq!(
        ok(&run("mv", &database, &["Other/Mail", "/"], &[])),
        "moved to `/`\n"
    );
    let work = {
        let vault = open(&database);
        vault
            .groups()
            .root
            .children
            .iter()
            .find(|g| g.name == "Work")
            .unwrap()
            .id
    };
    ok(&run("mv", &database, &["Mail", &work.to_string()], &[]));
    find(&open(&database), &["Work"], "Mail");
    failed(&run("mv", &database, &["Work/Mail", "Nowhere"], &[]), 5);
    failed(&run("mv", &database, &["Work/Nothing", "Other"], &[]), 5);
}

#[test]
fn groups_with_one_name_are_named_by_their_id() {
    let scratch = Scratch::new("twin-groups");
    let mut twins = Vec::new();
    let database = scratch.database(|v| {
        let root = v.groups().root.id;
        twins.push(v.add_group(root, NewGroup::new("Twin")).unwrap());
        twins.push(v.add_group(root, NewGroup::new("Twin")).unwrap());
        v.add_entry(root, NewEntry::new("Mail")).unwrap();
    });
    let output = run("mv", &database, &["Mail", "Twin"], &[]);
    let err = failed(&output, 6);
    assert!(err.contains("matches 2 groups"), "{err}");
    for twin in &twins {
        assert!(err.contains(&twin.to_string()), "{err}");
    }
    ok(&run("mv", &database, &["Mail", &twins[1].to_string()], &[]));
    let vault = open(&database);
    let mail = vault
        .entries(Filter::All)
        .into_iter()
        .find(|e| e.title == "Mail")
        .unwrap();
    assert_eq!(mail.group, twins[1]);
}

// ---- passwd --------------------------------------------------------------------------------

#[test]
fn passwd_changes_the_master_password_and_the_old_one_is_refused() {
    let scratch = Scratch::new("passwd");
    let (database, id) = database_with_mail(&scratch);
    let before = bytes(&database);
    let output = run(
        "passwd",
        &database,
        &[],
        &[("KEEDEX_NEW_PASSWORD", "new-master-Zq8")],
    );
    assert_eq!(ok(&output), "the master password was changed\n");
    assert_clean(&output, &["new-master-Zq8", PASSWORD]);
    // The warning names what still opens with the old password.
    let err = text(&output.stderr);
    assert!(err.contains("keedex: warning:"), "{err}");
    assert!(err.contains("still open older copies"), "{err}");
    assert!(
        err.contains("version history of any cloud or sync service"),
        "{err}"
    );
    assert_ne!(bytes(&database), before);
    assert_eq!(names(&scratch), ONLY, "no copy under the old password");

    // The new password opens it, and the old one is refused, by the vault and by the binary.
    let vault = Vault::open(&database, &Credentials::password("new-master-Zq8")).unwrap();
    assert_eq!(secret(&vault, id, FieldRef::Password), "old-pass-Zq6");
    assert!(matches!(
        Vault::open(&database, &Credentials::password(PASSWORD)),
        Err(vault::Error::WrongCredentials)
    ));
    let output = run("list", &database, &[], &[]);
    assert_eq!(code(&output), 3);
    let mut cmd = keedex(&["list", db(&database)]);
    cmd.env("KEEDEX_PASSWORD", "new-master-Zq8");
    assert_eq!(code(&cmd.output().unwrap()), 0);
}

#[test]
fn passwd_reads_the_new_password_from_standard_input() {
    let scratch = Scratch::new("passwd-stdin");
    let database = scratch.empty_database();
    let output = run_piped("passwd", &database, &[], &[], "piped-master-Zq9\n");
    ok(&output);
    assert_clean(&output, &["piped-master-Zq9"]);
    Vault::open(&database, &Credentials::password("piped-master-Zq9")).unwrap();
    // Nothing to read it from is a usage error, and the file stays as it is.
    let before = bytes(&database);
    let mut cmd = keedex(&["passwd", db(&database)]);
    cmd.env("KEEDEX_PASSWORD", "piped-master-Zq9");
    let err = failed(&cmd.output().unwrap(), 2);
    assert!(err.contains("KEEDEX_NEW_PASSWORD"), "{err}");
    assert_eq!(bytes(&database), before);
}

#[test]
fn passwd_adds_changes_and_removes_a_key_file() {
    let scratch = Scratch::new("passwd-key");
    let database = scratch.empty_database();
    let key1 = scratch.path("one.key");
    let key2 = scratch.path("two.key");
    std::fs::write(&key1, b"key file one, any bytes at all").unwrap();
    std::fs::write(&key2, b"key file two, other bytes").unwrap();
    let both = |key: &Path, password: &str| {
        Credentials::password(password).with_key_file(std::fs::read(key).unwrap())
    };

    // Keep the password, add a key file.
    let output = run(
        "passwd",
        &database,
        &["--keep-password", "--new-key-file", db(&key1)],
        &[],
    );
    assert_eq!(ok(&output), "the key file was added\n");
    Vault::open(&database, &both(&key1, PASSWORD)).unwrap();
    assert!(Vault::open(&database, &Credentials::password(PASSWORD)).is_err());

    // A new password and another key file; the old key file is needed to open it.
    let mut cmd = keedex(&[
        "passwd",
        db(&database),
        "-k",
        db(&key1),
        "--new-key-file",
        db(&key2),
    ]);
    cmd.env("KEEDEX_NEW_PASSWORD", "second-Zq0");
    assert_eq!(
        ok(&cmd.output().unwrap()),
        "the master password was changed and the key file was replaced\n"
    );
    Vault::open(&database, &both(&key2, "second-Zq0")).unwrap();

    // The key file stays when it is not mentioned: it is the one the database was opened with.
    let mut cmd = keedex(&["passwd", db(&database), "-k", db(&key2)]);
    cmd.env("KEEDEX_PASSWORD", "second-Zq0");
    cmd.env("KEEDEX_NEW_PASSWORD", "third-Zq0");
    ok(&cmd.output().unwrap());
    Vault::open(&database, &both(&key2, "third-Zq0")).unwrap();

    // Remove the key file, keeping the password.
    let mut cmd = keedex(&[
        "passwd",
        db(&database),
        "-k",
        db(&key2),
        "--remove-key-file",
        "--keep-password",
    ]);
    cmd.env("KEEDEX_PASSWORD", "third-Zq0");
    assert_eq!(ok(&cmd.output().unwrap()), "the key file was removed\n");
    Vault::open(&database, &Credentials::password("third-Zq0")).unwrap();

    // A key file that does not exist is refused before anything is read or written.
    let before = bytes(&database);
    let mut cmd = keedex(&[
        "passwd",
        db(&database),
        "--keep-password",
        "--new-key-file",
        db(&scratch.path("missing.key")),
    ]);
    cmd.env("KEEDEX_PASSWORD", "third-Zq0");
    failed(&cmd.output().unwrap(), 4);
    // Nothing to change, and nothing left to open it with, are usage errors.
    let mut cmd = keedex(&["passwd", db(&database), "--keep-password"]);
    cmd.env("KEEDEX_PASSWORD", "third-Zq0");
    failed(&cmd.output().unwrap(), 2);
    let mut cmd = keedex(&["passwd", db(&database), "--no-new-password"]);
    cmd.env("KEEDEX_PASSWORD", "third-Zq0");
    let err = failed(&cmd.output().unwrap(), 2);
    assert!(err.contains("neither a password nor a key file"), "{err}");
    assert_eq!(bytes(&database), before);
}

#[test]
fn passwd_can_make_a_key_file_only_database() {
    let scratch = Scratch::new("passwd-keyonly");
    let database = scratch.empty_database();
    let key = scratch.path("only.key");
    std::fs::write(&key, b"only the key file opens this").unwrap();
    let output = run(
        "passwd",
        &database,
        &["--no-new-password", "--new-key-file", db(&key)],
        &[],
    );
    assert_eq!(
        ok(&output),
        "the master password was removed and the key file was added; the database is \
         protected by the key file alone\n"
    );
    assert_eq!(names(&scratch), ["db.kdbx", "only.key"]);
    // It opens with the key file alone, through the binary as well.
    Vault::open(
        &database,
        &Credentials::key_file(std::fs::read(&key).unwrap()),
    )
    .unwrap();
    let output = keedex(&["list", db(&database), "-k", db(&key), "--no-password"])
        .output()
        .unwrap();
    ok(&output);
}

// ---- share ---------------------------------------------------------------------------------

/// A server on 127.0.0.1 that speaks as much of 1time.io as `share` needs: it stores what a
/// save sends and gives it back on a read. It keeps every request it saw.
struct Mock {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Mock {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (seen_in, stop_in) = (seen.clone(), stop.clone());
        let handle = thread::spawn(move || {
            let mut stored = String::new();
            while !stop_in.load(Ordering::SeqCst) {
                let mut stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(_) => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let request = read_request(&mut stream);
                let body = if request.starts_with("POST /api/saveSecret") {
                    stored = field(&request, "secretMessage");
                    format!(r#"{{"status":"ok","newId":"{}"}}"#, field(&request, "id"))
                } else if request.starts_with("POST /api/get") {
                    format!(r#"{{"status":"ok","cryptedMessage":"{stored}","viewsLeft":0}}"#)
                } else {
                    r#"{"status":"error"}"#.to_string()
                };
                seen_in.lock().unwrap().push(request);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        Self {
            port,
            seen,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// One HTTP request (head and body) read off `stream`, as text.
fn read_request(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let n = stream.read(&mut chunk).unwrap_or(0);
        buf.extend_from_slice(&chunk[..n]);
        let head = String::from_utf8_lossy(&buf).into_owned();
        if let Some(end) = head.find("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            if buf.len() >= end + 4 + length {
                break;
            }
        }
        if n == 0 || Instant::now() > deadline {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// The string value of a top-level key of the JSON body of a request.
fn field(request: &str, key: &str) -> String {
    let marker = format!("\"{key}\":\"");
    request
        .split(&marker)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or("")
        .to_string()
}

fn share(database: &Path, mock: &Mock, rest: &[&str], env: &[(&str, &str)]) -> Output {
    let mut args = vec!["share", db(database)];
    args.extend_from_slice(rest);
    let mut cmd = keedex(&args);
    cmd.env("KEEDEX_TEST_SHARE_URL", mock.url());
    for (name, value) in env {
        cmd.env(name, value);
    }
    cmd.output().unwrap()
}

/// What a reader of the link gets, asking the mock the way 1time.io would be asked.
fn read_link(mock: &Mock, link: &str, passphrase: &str) -> Result<String, share::Error> {
    let client = share::Client::new(
        share::UreqTransport::new("keedex-tests/1.0"),
        &mock.url(),
        "keedextests",
    )
    .unwrap();
    client
        .read_text(link, passphrase)
        .map(|revealed| revealed.text.expose().to_string())
}

#[test]
fn share_sends_the_password_to_the_server_and_prints_the_link() {
    let scratch = Scratch::new("share");
    let (database, _) = database_with_mail(&scratch);
    let mock = Mock::start();
    let output = share(&database, &mock, &["Work/Mail", "--yes"], &[]);
    let out = ok(&output);
    let link = out.trim_end();
    assert_eq!(out.lines().count(), 1, "{out}");
    assert!(link.starts_with(&format!("{}/", mock.url())), "{link}");

    // What it reports says what was shared, never the value, and never the link.
    let err = text(&output.stderr);
    assert!(err.contains("shared the password of 'Work/Mail'"), "{err}");
    assert!(err.contains("works once for 1 day"), "{err}");
    assert!(err.contains("127.0.0.1"), "{err}");
    assert!(
        !err.contains("old-pass-Zq6") && !err.contains(link),
        "{err}"
    );
    assert!(!out.contains("old-pass-Zq6"));

    // The request went to the mock, once, as a save, from this client.
    let requests = mock.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let request = &requests[0];
    assert!(
        request.starts_with("POST /api/saveSecret?src=keedex HTTP/1.1"),
        "{request}"
    );
    assert!(
        request
            .to_ascii_lowercase()
            .contains("user-agent: keedex-cli/"),
        "{request}"
    );
    // The server gets ciphertext: neither the value nor the key (which is only in the link).
    assert!(!request.contains("old-pass-Zq6"));
    let key = link.rsplit('/').next().unwrap();
    assert!(!request.contains(key));
    assert!(
        request.contains("\"duration\":86400") && !request.contains("\"views\""),
        "{request}"
    );

    // The link opens to the password.
    assert_eq!(read_link(&mock, link, "").unwrap(), "old-pass-Zq6");
}

#[test]
fn share_sends_another_field_for_the_time_and_views_asked_and_with_a_passphrase() {
    let scratch = Scratch::new("share-options");
    let (database, _) = database_with_mail(&scratch);
    let mock = Mock::start();
    // A custom field, a protected one, by its exact name.
    let output = share(
        &database,
        &mock,
        &[
            "Work/Mail",
            "--yes",
            "--field",
            "PIN",
            "--expires",
            "2h",
            "--views",
            "3",
            "--passphrase",
        ],
        &[("KEEDEX_SHARE_PASSPHRASE", "pass-phrase-Zq1")],
    );
    let out = ok(&output);
    let link = out.trim_end();
    let err = text(&output.stderr);
    assert!(
        err.contains("shared the field 'PIN' of 'Work/Mail'"),
        "{err}"
    );
    assert!(
        err.contains("works 3 times for 2 hours, with a passphrase"),
        "{err}"
    );
    assert_clean(&output, &["old-pin-Zq6", "pass-phrase-Zq1"]);
    let request = &mock.requests()[0];
    assert!(
        request.contains("\"duration\":7200") && request.contains("\"views\":3"),
        "{request}"
    );
    assert!(!request.contains("pass-phrase-Zq1") && !request.contains("old-pin-Zq6"));
    // Without the passphrase the reader cannot open it; with it, they get the field.
    assert!(read_link(&mock, link, "wrong").is_err());
    assert_eq!(
        read_link(&mock, link, "pass-phrase-Zq1").unwrap(),
        "old-pin-Zq6"
    );

    // The standard fields by name in any case, and the passphrase from standard input.
    let mut cmd = keedex(&[
        "share",
        db(&database),
        "Work/Mail",
        "--yes",
        "--field",
        "UserName",
        "--passphrase",
    ]);
    cmd.env("KEEDEX_TEST_SHARE_URL", mock.url());
    cmd.stdin(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"typed-phrase-Zq1\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let out = ok(&output);
    assert_eq!(
        read_link(&mock, out.trim_end(), "typed-phrase-Zq1").unwrap(),
        "old-user"
    );
}

#[test]
fn share_refuses_to_send_without_yes_when_there_is_no_terminal_to_ask_on() {
    let scratch = Scratch::new("share-refuse");
    let (database, _) = database_with_mail(&scratch);
    let mock = Mock::start();
    for stdin in [Stdio::null(), Stdio::piped()] {
        let mut cmd = keedex(&["share", db(&database), "Work/Mail"]);
        cmd.env("KEEDEX_TEST_SHARE_URL", mock.url()).stdin(stdin);
        let mut child = cmd.spawn().unwrap();
        // A piped "y" is no confirmation: only a terminal or --yes is.
        if let Some(mut input) = child.stdin.take() {
            let _ = input.write_all(b"y\n");
        }
        let output = child.wait_with_output().unwrap();
        let err = failed(&output, 2);
        assert!(
            err.contains("--yes") && err.contains("nothing was sent"),
            "{err}"
        );
        assert!(output.stdout.is_empty());
    }
    assert!(mock.requests().is_empty(), "no request was made");
}

#[test]
fn share_of_something_that_cannot_be_shared_sends_nothing() {
    let scratch = Scratch::new("share-nothing");
    let (database, _) = database_with_mail(&scratch);
    let mock = Mock::start();
    failed(&share(&database, &mock, &["Work/Nothing", "--yes"], &[]), 5);
    let err = failed(
        &share(
            &database,
            &mock,
            &["Work/Mail", "--yes", "--field", "Nope"],
            &[],
        ),
        5,
    );
    assert!(err.contains("no field `Nope`"), "{err}");
    // The standard names are the standard fields, a custom field called like one is reached
    // with --custom-field, and an empty field has nothing to share.
    let err = failed(
        &share(
            &database,
            &mock,
            &["Work/Mail", "--yes", "--custom-field", "password"],
            &[],
        ),
        5,
    );
    assert!(err.contains("no field `password`"), "{err}");
    let empty = scratch.path("empty.kdbx");
    let mut vault = Vault::create(&Credentials::password(PASSWORD), "E").unwrap();
    let root = vault.groups().root.id;
    vault.add_entry(root, NewEntry::new("NoPass")).unwrap();
    vault.save_as(&empty).unwrap();
    let err = failed(&share(&empty, &mock, &["NoPass", "--yes"], &[]), 1);
    assert!(err.contains("the password of this entry is empty"), "{err}");
    // A wrong master password sends nothing either.
    let mut cmd = keedex(&["share", db(&database), "Work/Mail", "--yes"]);
    cmd.env("KEEDEX_TEST_SHARE_URL", mock.url())
        .env("KEEDEX_PASSWORD", "wrong");
    failed(&cmd.output().unwrap(), 3);
    assert!(mock.requests().is_empty(), "{:?}", mock.requests());
}

#[test]
fn the_test_server_variable_takes_loopback_hosts_only() {
    let scratch = Scratch::new("share-url");
    let (database, _) = database_with_mail(&scratch);
    // Only names that are reserved for documentation and never resolve (RFC 2606), so that a
    // regression in the guard cannot send anything to a real service.
    for url in [
        "https://example.invalid",
        "https://sub.example.invalid",
        "http://sub.example.invalid:80",
        "http://127.0.0.1.example.invalid",
        "http://127.0.0.1@example.invalid",
        "ftp://127.0.0.1",
    ] {
        let mut cmd = keedex(&["share", db(&database), "Work/Mail", "--yes"]);
        cmd.env("KEEDEX_TEST_SHARE_URL", url);
        let output = cmd.output().unwrap();
        let err = failed(&output, 2);
        assert!(err.contains("KEEDEX_TEST_SHARE_URL"), "{url}: {err}");
        assert!(output.stdout.is_empty());
        assert_clean(&output, &["old-pass-Zq6"]);
    }
}

#[test]
fn a_server_that_is_not_there_is_a_plain_failure() {
    let scratch = Scratch::new("share-down");
    let (database, _) = database_with_mail(&scratch);
    // A loopback port that nothing listens on.
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let mut cmd = keedex(&["share", db(&database), "Work/Mail", "--yes"]);
    cmd.env("KEEDEX_TEST_SHARE_URL", format!("http://127.0.0.1:{port}"));
    let output = cmd.output().unwrap();
    let err = failed(&output, 1);
    assert!(
        err.contains("network error") && err.contains("nothing was shared"),
        "{err}"
    );
    assert!(output.stdout.is_empty());
    assert_clean(&output, &["old-pass-Zq6"]);
}

// ---- no secret anywhere --------------------------------------------------------------------

#[test]
fn no_command_prints_a_secret_it_was_not_asked_to() {
    let scratch = Scratch::new("no-leaks");
    let (database, id) = database_with_mail(&scratch);
    let secrets = [
        "env-leak-Zq1",
        "stdin-leak-Zq1",
        "field-leak-Zq1",
        "new-master-leak-Zq1",
        "old-pass-Zq6",
        "old-pin-Zq6",
        "JBSWY3DPEHPK3PXP",
        "share-phrase-leak-Zq1",
    ];
    let entry = id.to_string();
    let mock = Mock::start();
    // Every run, with the exit code it has to have: a run that fails for another reason than the
    // one meant checks nothing. The order matters: `share` runs while `A/One` is still there,
    // and `rm` and `rmdir` come after the commands that need what they delete.
    let runs: Vec<(&str, i32, Output)> = vec![
        (
            "add A/One",
            0,
            run(
                "add",
                &database,
                &[
                    "A/One",
                    "--create-groups",
                    "--protected-field",
                    "F",
                    "--totp",
                ],
                &[
                    ("KEEDEX_ENTRY_PASSWORD", "env-leak-Zq1"),
                    ("KEEDEX_PROTECTED_FIELD_1", "field-leak-Zq1"),
                    ("KEEDEX_ENTRY_TOTP", "JBSWY3DPEHPK3PXP"),
                ],
            ),
        ),
        (
            "add A/Two from stdin",
            0,
            run_piped(
                "add",
                &database,
                &["A/Two", "--protected-field", "F"],
                &[],
                "stdin-leak-Zq1\nfield-leak-Zq1\n",
            ),
        ),
        // Refused for a duplicate, for a character, and for a missing source.
        (
            "add duplicate",
            1,
            run(
                "add",
                &database,
                &["A/One"],
                &[("KEEDEX_ENTRY_PASSWORD", "env-leak-Zq1")],
            ),
        ),
        (
            "add bad character",
            2,
            run(
                "add",
                &database,
                &["A/Three"],
                &[("KEEDEX_ENTRY_PASSWORD", "env-leak-Zq1\u{1}")],
            ),
        ),
        ("add no source", 2, run("add", &database, &["A/Three"], &[])),
        (
            "edit password and PIN",
            0,
            run(
                "edit",
                &database,
                &[&entry, "--password", "--protected-field", "PIN"],
                &[
                    ("KEEDEX_ENTRY_PASSWORD", "env-leak-Zq1"),
                    ("KEEDEX_PROTECTED_FIELD_1", "field-leak-Zq1"),
                ],
            ),
        ),
        (
            "edit password",
            0,
            run(
                "edit",
                &database,
                &[&entry, "--password"],
                &[("KEEDEX_ENTRY_PASSWORD", "env-leak-Zq1")],
            ),
        ),
        (
            "edit generate",
            0,
            run("edit", &database, &[&entry, "--generate=44"], &[]),
        ),
        ("mv", 0, run("mv", &database, &[&entry, "A"], &[])),
        ("share with a passphrase", 0, {
            let mut cmd = keedex(&["share", db(&database), "A/One", "--yes", "--passphrase"]);
            cmd.env("KEEDEX_TEST_SHARE_URL", mock.url())
                .env("KEEDEX_SHARE_PASSPHRASE", "share-phrase-leak-Zq1");
            cmd.output().unwrap()
        }),
        ("rm", 0, run("rm", &database, &[&entry], &[])),
        (
            "rm permanent",
            0,
            run("rm", &database, &[&entry, "--permanent"], &[]),
        ),
        ("rmdir", 0, run("rmdir", &database, &["A"], &[])),
        ("mkdir", 0, run("mkdir", &database, &["-p", "B/C"], &[])),
        (
            "passwd",
            0,
            run(
                "passwd",
                &database,
                &[],
                &[("KEEDEX_NEW_PASSWORD", "new-master-leak-Zq1")],
            ),
        ),
    ];
    for (name, expected, output) in &runs {
        assert_eq!(code(output), *expected, "{name}: {}", text(&output.stderr));
        assert_clean(output, &secrets);
        // Only `share` prints a link, and the link is not any of the secrets.
        assert!(
            !text(&output.stdout).contains("-leak-"),
            "{name}: {}",
            text(&output.stdout)
        );
    }
    // The share run really sent something, and only once.
    assert_eq!(mock.requests().len(), 1);
    // The generated password is not printed either (no --show), and the new master password
    // is not in an error message of the opening that follows.
    let output = run("list", &database, &[], &[]);
    failed(&output, 3);
    assert_clean(&output, &secrets);
}

// ---- the findings of the review -----------------------------------------------------------

/// A database built with `kdbx` directly, so that titles can be protected. Groups `Work` and
/// `Other`; `Work` has a protected entry titled `TopSecretTitle` and a plain `SharedTitle`;
/// `Other` has a protected `TopSecretTitle`, a protected `SharedTitle` and a plain `Plain`.
fn protected_titles_database(scratch: &Scratch) -> PathBuf {
    let mut db = kdbx::new_database("Built");
    {
        let mut root = db.root_mut();
        {
            let mut work = root.add_group();
            work.name = "Work".into();
            let mut e = work.add_entry();
            e.set_protected("Title", "TopSecretTitle");
            e.set_unprotected("UserName", "work-secret");
            let mut e = work.add_entry();
            e.set_unprotected("Title", "SharedTitle");
        }
        let mut other = root.add_group();
        other.name = "Other".into();
        let mut e = other.add_entry();
        e.set_protected("Title", "TopSecretTitle");
        e.set_unprotected("UserName", "other-secret");
        let mut e = other.add_entry();
        e.set_protected("Title", "SharedTitle");
        e.set_unprotected("UserName", "other-shared");
        let mut e = other.add_entry();
        e.set_unprotected("Title", "Plain");
    }
    let path = scratch.path("db.kdbx");
    std::fs::write(
        &path,
        kdbx::save(&db, &kdbx::Credentials::password(PASSWORD)).unwrap(),
    )
    .unwrap();
    path
}

/// The ID in the last column of the `list` line whose user name is `username`.
fn id_by_username(database: &Path, username: &str) -> String {
    let listed = text(&run("list", database, &[], &[]).stdout);
    listed
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .find(|columns| columns[1] == username)
        .unwrap_or_else(|| panic!("{listed}"))[3]
        .to_string()
}

#[test]
fn a_protected_title_is_never_printed_by_a_duplicate_error() {
    let scratch = Scratch::new("protected-title");
    let database = protected_titles_database(&scratch);
    let before = bytes(&database);
    let work_secret = id_by_username(&database, "work-secret");
    let other_secret = id_by_username(&database, "other-secret");
    let other_shared = id_by_username(&database, "other-shared");

    // `list` shows such titles as the placeholder, and so do the errors.
    let listed = text(&run("list", &database, &[], &[]).stdout);
    assert!(listed.contains("********") && !listed.contains("TopSecretTitle"));

    let mut outputs = vec![
        // Moving a protected title onto the same protected title.
        ("mv", run("mv", &database, &[&other_secret, "Work"], &[])),
        (
            "edit --move-to",
            run(
                "edit",
                &database,
                &[&other_secret, "--move-to", "Work"],
                &[],
            ),
        ),
        // Moving a protected title onto a plain one of the same title.
        (
            "mv onto plain",
            run("mv", &database, &[&other_shared, "Work"], &[]),
        ),
        // Adding, and retitling to, the title of a protected entry.
        (
            "add",
            run(
                "add",
                &database,
                &["Work/TopSecretTitle", "--empty-password"],
                &[],
            ),
        ),
        (
            "edit --title",
            run(
                "edit",
                &database,
                &["Other/Plain", "--title", "TopSecretTitle"],
                &[],
            ),
        ),
        (
            "edit --title --move-to",
            run(
                "edit",
                &database,
                &[
                    "Other/Plain",
                    "--title",
                    "TopSecretTitle",
                    "--move-to",
                    "Work",
                ],
                &[],
            ),
        ),
    ];
    for (name, output) in outputs.drain(..) {
        let err = failed(&output, 1);
        assert!(
            !err.contains("TopSecretTitle") && !err.contains("SharedTitle"),
            "{name}: {err}"
        );
        assert!(
            err.contains("an entry titled `********` in"),
            "{name}: {err}"
        );
        assert!(err.contains("--allow-duplicate"), "{name}: {err}");
        assert!(output.stdout.is_empty());
    }
    // The existing entry is named by its ID.
    let err = failed(&run("mv", &database, &[&other_secret, "Work"], &[]), 1);
    assert!(err.contains(&work_secret), "{err}");
    assert_eq!(bytes(&database), before, "a refused command writes nothing");

    // With the option it goes through, and a plain title is still shown as it is.
    ok(&run(
        "mv",
        &database,
        &[&other_secret, "Work", "--allow-duplicate"],
        &[],
    ));
    let err = failed(
        &run("add", &database, &["Other/Plain", "--empty-password"], &[]),
        1,
    );
    assert!(err.contains("an entry titled `Plain` in `Other`"), "{err}");
}

#[test]
fn an_edit_that_needs_no_comparison_does_not_look_at_a_protected_title() {
    // Nothing observable is printed either way; what is checked is that such edits work on an
    // entry whose title is protected, and that a title that is not changed is no duplicate.
    let scratch = Scratch::new("protected-title-edit");
    let database = protected_titles_database(&scratch);
    let work_secret = id_by_username(&database, "work-secret");
    ok(&run(
        "edit",
        &database,
        &[&work_secret, "--username", "renamed"],
        &[],
    ));
    // Moving it to a group where the protected title is free is fine.
    ok(&run("mkdir", &database, &["Free"], &[]));
    ok(&run("mv", &database, &[&work_secret, "Free"], &[]));
    assert_eq!(
        id_by_username(&database, "renamed"),
        work_secret,
        "the same entry"
    );
}

#[cfg(unix)]
fn mkfifo(path: &Path) {
    let status = Command::new("mkfifo").arg(path).status().unwrap();
    assert!(status.success());
}

/// The binary, killed and failed if it has not finished in `seconds`: a prompt that waits for a
/// terminal must not hang a test run.
fn output_within(mut cmd: Command, seconds: u64) -> Output {
    cmd.stdin(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the command did not finish in {seconds} s");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
#[test]
fn a_new_key_file_that_is_the_database_is_refused() {
    let scratch = Scratch::new("passwd-key-guard");
    let database = scratch.empty_database();
    ok(&run("add", &database, &["One", "--empty-password"], &[]));
    let link = scratch.path("link-to-db");
    std::os::unix::fs::symlink(&database, &link).unwrap();
    let hard = scratch.path("hard-link-to-db");
    std::fs::hard_link(&database, &hard).unwrap();
    let dotted = scratch.path("dir-detour/../db.kdbx");
    std::fs::create_dir(scratch.path("dir-detour")).unwrap();
    let before = bytes(&database);
    for (what, key) in [
        ("the database", &database),
        ("a symbolic link to it", &link),
        ("a hard link to it", &hard),
        ("a path with a detour", &dotted),
    ] {
        let output = run(
            "passwd",
            &database,
            &["--keep-password", "--new-key-file", db(key)],
            &[],
        );
        let err = failed(&output, 2);
        assert!(err.contains("the new key file"), "{what}: {err}");
        assert!(err.contains("nothing was changed"), "{what}: {err}");
        assert_eq!(bytes(&database), before, "{what}");
    }
    // The database reached through a symbolic link: the real file is refused too.
    let real_dir = scratch.path("real");
    std::fs::create_dir(&real_dir).unwrap();
    let real = real_dir.join("db.kdbx");
    std::fs::rename(&database, &real).unwrap();
    let via_link = scratch.path("via-link.kdbx");
    std::os::unix::fs::symlink(&real, &via_link).unwrap();
    let err = failed(
        &run(
            "passwd",
            &via_link,
            &["--keep-password", "--new-key-file", db(&real)],
            &[],
        ),
        2,
    );
    assert!(err.contains("the database itself"), "{err}");
    assert_eq!(bytes(&real), before);
    // Another file is fine, also one called `<name>.bak`: a save does not touch it.
    let key = real_dir.join("db.kdbx.bak");
    std::fs::write(&key, b"an ordinary key file").unwrap();
    ok(&run(
        "passwd",
        &real,
        &["--keep-password", "--new-key-file", db(&key)],
        &[],
    ));
    assert_eq!(bytes(&key), b"an ordinary key file");
}

#[cfg(unix)]
#[test]
fn a_key_file_is_a_small_regular_file() {
    let scratch = Scratch::new("key-file-kinds");
    let database = scratch.empty_database();
    let before = bytes(&database);
    // Devices, named pipes and files that are far too big are usage errors and never read whole.
    let fifo = scratch.path("pipe.key");
    mkfifo(&fifo);
    let big = scratch.path("big.key");
    std::fs::File::create(&big)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    let exact = scratch.path("exact.key");
    std::fs::File::create(&exact)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();
    let kinds: [(&str, &Path, i32); 4] = [
        ("/dev/zero", Path::new("/dev/zero"), 2),
        ("/dev/null", Path::new("/dev/null"), 2),
        ("a named pipe", &fifo, 2),
        ("a file over the limit", &big, 2),
    ];
    for (what, key, expected) in kinds {
        // As the key file of an opening, `-k`...
        let mut cmd = keedex(&["list", db(&database), "-k", db(key)]);
        cmd.stdout(Stdio::piped());
        let output = output_within(cmd, 20);
        let err = failed(&output, expected);
        assert!(err.contains("key file"), "{what}: {err}");
        // ... and as the new key file of `passwd`.
        let cmd = keedex(&[
            "passwd",
            db(&database),
            "--keep-password",
            "--new-key-file",
            db(key),
        ]);
        failed(&output_within(cmd, 20), expected);
        assert_eq!(bytes(&database), before, "{what}");
    }
    // A directory is a file problem, as before; a file of exactly the limit is read (and a key
    // file that is all zeros is of course a bad key).
    let cmd = keedex(&["list", db(&database), "-k", db(&scratch.0)]);
    failed(&output_within(cmd, 20), 4);
    let cmd = keedex(&["list", db(&database), "-k", db(&exact)]);
    let output = output_within(cmd, 60);
    assert_eq!(code(&output), 3, "{}", text(&output.stderr));
}

#[test]
fn an_empty_new_master_password_is_refused() {
    let scratch = Scratch::new("passwd-empty");
    let database = scratch.empty_database();
    let before = bytes(&database);
    // A line that is empty on standard input, and a variable that is set but empty.
    let output = run_piped("passwd", &database, &[], &[], "\n");
    let err = failed(&output, 2);
    assert!(
        err.contains("new master password is empty") && err.contains("--no-new-password"),
        "{err}"
    );
    let output = run("passwd", &database, &[], &[("KEEDEX_NEW_PASSWORD", "")]);
    failed(&output, 2);
    assert_eq!(bytes(&database), before);
    // With a key file, too: the vault would take an empty password next to a key file for none.
    let key = scratch.path("k.key");
    std::fs::write(&key, b"key bytes").unwrap();
    failed(
        &run(
            "passwd",
            &database,
            &["--new-key-file", db(&key)],
            &[("KEEDEX_NEW_PASSWORD", "")],
        ),
        2,
    );
    assert_eq!(bytes(&database), before);
    // The way to have no password is explicit, and the message says what happened.
    let output = run(
        "passwd",
        &database,
        &["--no-new-password", "--new-key-file", db(&key)],
        &[],
    );
    assert_eq!(
        ok(&output),
        "the master password was removed and the key file was added; the database is \
         protected by the key file alone\n"
    );
    Vault::open(
        &database,
        &Credentials::key_file(std::fs::read(&key).unwrap()),
    )
    .unwrap();
}

#[test]
fn passwd_tells_what_it_did_in_every_combination() {
    let scratch = Scratch::new("passwd-messages");
    let database = scratch.empty_database();
    let key1 = scratch.path("one.key");
    let key2 = scratch.path("two.key");
    std::fs::write(&key1, b"key one").unwrap();
    std::fs::write(&key2, b"key two").unwrap();
    let step = |args: &[&str], password: &str, new: Option<&str>| -> String {
        let mut all = vec!["passwd", db(&database)];
        all.extend_from_slice(args);
        let mut cmd = keedex(&all);
        cmd.env("KEEDEX_PASSWORD", password);
        if let Some(new) = new {
            cmd.env("KEEDEX_NEW_PASSWORD", new);
        }
        ok(&cmd.output().unwrap())
    };
    assert_eq!(
        step(&[], PASSWORD, Some("p2")),
        "the master password was changed\n"
    );
    assert_eq!(
        step(
            &["--keep-password", "--new-key-file", db(&key1)],
            "p2",
            None
        ),
        "the key file was added\n"
    );
    assert_eq!(
        step(
            &[
                "-k",
                db(&key1),
                "--keep-password",
                "--new-key-file",
                db(&key2)
            ],
            "p2",
            None
        ),
        "the key file was replaced\n"
    );
    assert_eq!(
        step(&["-k", db(&key2), "--no-new-password"], "p2", None),
        "the master password was removed; the database is protected by the key file alone\n"
    );
    // Opened by the key file alone: a password is now set, not changed.
    let mut cmd = keedex(&["passwd", db(&database), "-k", db(&key2), "--no-password"]);
    cmd.env("KEEDEX_NEW_PASSWORD", "p3");
    assert_eq!(ok(&cmd.output().unwrap()), "the master password was set\n");
    assert_eq!(
        step(
            &["-k", db(&key2), "--remove-key-file", "--keep-password"],
            "p3",
            None
        ),
        "the key file was removed\n"
    );
    // A key file removed from a database that has none is an error, not a success; so are the
    // combinations that change nothing or leave nothing. None of them writes.
    let before = bytes(&database);
    for (args, password) in [
        (vec!["--remove-key-file", "--keep-password"], "p3"),
        (vec!["--remove-key-file"], "p3"),
        (vec!["--no-new-password"], "p3"),
        (vec!["--keep-password"], "p3"),
    ] {
        let mut all = vec!["passwd", db(&database)];
        all.extend_from_slice(&args);
        let mut cmd = keedex(&all);
        cmd.env("KEEDEX_PASSWORD", password)
            .env("KEEDEX_NEW_PASSWORD", "never");
        failed(&output_within(cmd, 20), 2);
    }
    // The same key file, kept: nothing would change.
    let mut cmd = keedex(&[
        "passwd",
        db(&database),
        "--keep-password",
        "-k",
        db(&key2),
        "--new-key-file",
        db(&key2),
    ]);
    cmd.env("KEEDEX_PASSWORD", "p3");
    failed(&output_within(cmd, 20), 2);
    assert_eq!(bytes(&database), before);
}

/// A database with `Work` (and `Work/Mail`), `Other` and a recycle bin that holds `Gone`
/// (an entry) and `GoneGroup`; the bin sits where `place_bin` puts it.
fn bin_database(
    scratch: &Scratch,
    place_bin: impl FnOnce(&mut Vault, vault::GroupId, vault::GroupId),
) -> PathBuf {
    scratch.database(|v| {
        let root = v.groups().root.id;
        let work = v.add_group(root, NewGroup::new("Work")).unwrap();
        v.add_group(root, NewGroup::new("Other")).unwrap();
        v.add_entry(work, NewEntry::new("Mail")).unwrap();
        let gone = v.add_entry(root, NewEntry::new("Gone")).unwrap();
        let gone_group = v.add_group(root, NewGroup::new("GoneGroup")).unwrap();
        v.delete_entry(gone).unwrap();
        v.delete_group(gone_group).unwrap();
        let bin = v.recycle_bin().unwrap();
        place_bin(v, bin, work);
    })
}

#[test]
fn a_deletion_that_would_be_permanent_needs_permanent() {
    // The recycle bin lives inside the group that is deleted.
    let scratch = Scratch::new("permanent-inside");
    let database = bin_database(&scratch, |v, bin, work| {
        v.move_group(bin, work).unwrap();
    });
    let before = bytes(&database);
    let err = failed(&run("rmdir", &database, &["Work"], &[]), 2);
    assert!(
        err.contains("recycle bin is inside it") && err.contains("--permanent"),
        "{err}"
    );
    assert!(err.contains("for good"), "{err}");
    assert_eq!(bytes(&database), before, "nothing was deleted");
    // The same by ID, and what the message says holds: with the option it goes, bin and all.
    let work_id = open(&database).groups().root.children[0].id;
    failed(&run("rmdir", &database, &[&work_id.to_string()], &[]), 2);
    let output = run("rmdir", &database, &["Work", "--permanent"], &[]);
    assert_eq!(ok(&output), "deleted permanently\n");
    assert!(output.stderr.is_empty(), "{}", text(&output.stderr));
    assert!(open(&database).recycle_bin().is_none());

    // A group inside the recycle bin, and the recycle bin itself.
    let scratch = Scratch::new("permanent-bin");
    let database = bin_database(&scratch, |_, _, _| {});
    let before = bytes(&database);
    let vault = open(&database);
    let bin = vault.recycle_bin().unwrap();
    let inside = vault
        .groups()
        .root
        .children
        .iter()
        .find(|g| g.is_recycle_bin)
        .unwrap()
        .children[0]
        .id;
    let gone = vault.entries(Filter::InGroup(bin))[0].id;
    for (target, why) in [
        (inside.to_string(), "inside the recycle bin"),
        (bin.to_string(), "the recycle bin itself"),
    ] {
        let err = failed(&run("rmdir", &database, &[&target], &[]), 2);
        assert!(err.contains(why) && err.contains("--permanent"), "{err}");
    }
    let err = failed(&run("rm", &database, &[&gone.to_string()], &[]), 2);
    assert!(err.contains("in the recycle bin already"), "{err}");
    assert_eq!(bytes(&database), before);
    assert_eq!(
        ok(&run(
            "rm",
            &database,
            &[&gone.to_string(), "--permanent"],
            &[]
        )),
        "deleted permanently\n"
    );
    assert_eq!(
        ok(&run(
            "rmdir",
            &database,
            &[&inside.to_string(), "--permanent"],
            &[]
        )),
        "deleted permanently\n"
    );

    // The recycle bin is turned off.
    let scratch = Scratch::new("permanent-off");
    let database = bin_database(&scratch, |v, _, _| {
        v.set_recycle_bin_enabled(false);
    });
    let before = bytes(&database);
    let err = failed(&run("rm", &database, &["Work/Mail"], &[]), 2);
    assert!(
        err.contains("turned off") && err.contains("--permanent"),
        "{err}"
    );
    let err = failed(&run("rmdir", &database, &["Work"], &[]), 2);
    assert!(
        err.contains("turned off") && err.contains("--permanent"),
        "{err}"
    );
    assert_eq!(bytes(&database), before);
    assert_eq!(
        ok(&run("rm", &database, &["Work/Mail", "--permanent"], &[])),
        "deleted permanently\n"
    );
    assert_eq!(
        ok(&run("rmdir", &database, &["Work", "--permanent"], &[])),
        "deleted permanently\n"
    );
    // A deletion that is recycled needs nothing.
    let scratch = Scratch::new("permanent-normal");
    let database = bin_database(&scratch, |_, _, _| {});
    assert_eq!(
        ok(&run("rm", &database, &["Work/Mail"], &[])),
        "moved to the recycle bin\n"
    );
    assert_eq!(
        ok(&run("rmdir", &database, &["Other"], &[])),
        "moved to the recycle bin\n"
    );
}

#[test]
fn secrets_left_on_standard_input_are_refused_and_nothing_is_saved() {
    let scratch = Scratch::new("stdin-extra");
    let database = scratch.empty_database();
    let before = bytes(&database);
    // The classic: a variable left in the environment shifts the lines.
    let output = run_piped(
        "add",
        &database,
        &["Mail", "--protected-field", "PIN"],
        &[("KEEDEX_ENTRY_PASSWORD", "stale-env-Zq1")],
        "intended-pass-Zq1\nintended-pin-Zq1\n",
    );
    let err = failed(&output, 2);
    assert!(
        err.contains("unexpected extra input after the last secret"),
        "{err}"
    );
    assert_clean(
        &output,
        &["stale-env-Zq1", "intended-pass-Zq1", "intended-pin-Zq1"],
    );
    assert_eq!(bytes(&database), before);
    assert!(open(&database).entries(Filter::All).is_empty());
    // Anything after the last line, a blank line too, is data.
    for input in ["pass\nmore\n", "pass\n\n", "pass\n \n", "pass\r\n\r\n"] {
        let output = run_piped("add", &database, &["Mail"], &[], input);
        failed(&output, 2);
        assert_eq!(bytes(&database), before, "{input:?}");
    }
    // Exactly the lines that are needed: the end of the input right after, with or without the
    // line feed of the last one.
    ok(&run_piped("add", &database, &["One"], &[], "pass\n"));
    ok(&run_piped("add", &database, &["Two"], &[], "pass"));
    // A secret that has its variable takes no line, and a run that reads none from standard
    // input does not look at what is there.
    ok(&run_piped(
        "add",
        &database,
        &["Three"],
        &[("KEEDEX_ENTRY_PASSWORD", "x")],
        "junk that nobody reads\nmore\n",
    ));
    ok(&run_piped(
        "add",
        &database,
        &["Four", "--generate"],
        &[],
        "junk\n",
    ));
    // The other commands that read secrets.
    let before = bytes(&database);
    let output = run_piped("passwd", &database, &[], &[], "new-pass-Zq1\nextra\n");
    failed(&output, 2);
    assert_clean(&output, &["new-pass-Zq1"]);
    assert_eq!(bytes(&database), before);
    let scratch = Scratch::new("stdin-extra-share");
    let (database, _) = database_with_mail(&scratch);
    let mock = Mock::start();
    let mut cmd = keedex(&["share", db(&database), "Work/Mail", "--yes", "--passphrase"]);
    cmd.env("KEEDEX_TEST_SHARE_URL", mock.url());
    cmd.stdin(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"phrase\nextra\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    failed(&output, 2);
    assert!(mock.requests().is_empty(), "nothing was sent");
    assert!(output.stdout.is_empty());
}

#[test]
fn paths_have_one_rule_for_the_top_group_and_for_empty_names() {
    let scratch = Scratch::new("paths");
    let database = scratch.empty_database();
    let env = [("KEEDEX_ENTRY_PASSWORD", "x")];
    let before = bytes(&database);
    // An empty name anywhere but at the very start is a usage error, for every command that
    // makes or names a group, and nothing is written.
    for args in [
        &["add", "Work//T2", "--create-groups"][..],
        &["add", "Work/", "--create-groups"],
        &["add", "//T", "--create-groups"],
        &["add", "/", "--create-groups"],
        &["add", "", "--create-groups"],
        &["mkdir", "-p", "Work//X"],
        &["mkdir", "-p", "//Work"],
        &["mkdir", "Work/"],
        &["mkdir", ""],
        &["rmdir", "Work//X"],
        &["rmdir", ""],
    ] {
        let mut all = vec![args[0], db(&database)];
        all.extend_from_slice(&args[1..]);
        let mut cmd = keedex(&all);
        cmd.env("KEEDEX_ENTRY_PASSWORD", "x");
        let err = failed(&output_within(cmd, 20), 2);
        assert!(err.contains("empty name"), "{args:?}: {err}");
        assert_eq!(bytes(&database), before, "{args:?}");
    }
    // A single leading `/` is the top group.
    let out = ok(&run("add", &database, &["/T", "--create-groups"], &env));
    let t: EntryId = out.trim_end().parse().unwrap();
    assert_eq!(find(&open(&database), &[], "T"), t);
    ok(&run("mkdir", &database, &["-p", "/Work/X"], &[]));
    ok(&run(
        "add",
        &database,
        &["/Work/X/Y", "--empty-password"],
        &[],
    ));
    ok(&run("mv", &database, &["/T", "/Work"], &[]));
    find(&open(&database), &["Work"], "T");
    failed(&run("mv", &database, &["Work/T", "//Work"], &[]), 2);
    // No group, and no entry, was made with an empty name.
    let vault = open(&database);
    fn names(node: &vault::GroupNode, out: &mut Vec<String>) {
        out.push(node.name.clone());
        for child in &node.children {
            names(child, out);
        }
    }
    let mut all = Vec::new();
    for child in &vault.groups().root.children {
        names(child, &mut all);
    }
    assert!(all.iter().all(|name| !name.is_empty()), "{all:?}");
    assert!(
        vault
            .entries(Filter::All)
            .iter()
            .all(|e| !e.title.is_empty()),
        "{:?}",
        vault.entries(Filter::All)
    );
    // An entry is found by the path it was added with, with or without the slash.
    ok(&run("show", &database, &["/Work/T"], &[]));
    ok(&run("show", &database, &["Work/T"], &[]));
    // A `/` that belongs to a name is escaped, also at the start.
    ok(&run(
        "mkdir",
        &database,
        &["-p", "\\/slashed/in\\/side"],
        &[],
    ));
    let vault = open(&database);
    let slashed = vault
        .groups()
        .root
        .children
        .iter()
        .find(|g| g.name == "/slashed")
        .unwrap()
        .children[0]
        .id;
    assert_eq!(vault.group(slashed).unwrap().path, ["/slashed", "in/side"]);
    ok(&run(
        "add",
        &database,
        &["\\/slashed/in\\/side/\\/title", "--empty-password"],
        &[],
    ));
    find(&open(&database), &["/slashed", "in/side"], "/title");
}

#[test]
fn edit_will_not_unprotect_a_protected_field() {
    let scratch = Scratch::new("edit-protected-field");
    let (database, id) = database_with_mail(&scratch);
    let before = bytes(&database);
    let output = run(
        "edit",
        &database,
        &[&id.to_string(), "--field", "PIN=new-plain-pin-Zq2"],
        &[],
    );
    let err = failed(&output, 2);
    assert!(
        err.contains("--protected-field PIN") && err.contains("protected"),
        "{err}"
    );
    assert_eq!(bytes(&database), before);
    assert_eq!(secret(&open(&database), id, custom("PIN")), "old-pin-Zq6");
    // A plain field is still set with --field, and with --protected-field it becomes protected,
    // which the output says.
    ok(&run(
        "edit",
        &database,
        &[&id.to_string(), "--field", "Plain=p2"],
        &[],
    ));
    let output = run(
        "edit",
        &database,
        &[&id.to_string(), "--protected-field", "Plain"],
        &[("KEEDEX_PROTECTED_FIELD_1", "now-secret-Zq2")],
    );
    assert_eq!(ok(&output), "changed\n");
    let err = text(&output.stderr);
    assert!(
        err.contains("the field `Plain` was not protected; it is protected now"),
        "{err}"
    );
    assert_clean(&output, &["now-secret-Zq2"]);
    let vault = open(&database);
    let view = vault.entry(id).unwrap();
    let plain = view.fields.iter().find(|f| f.name == "Plain").unwrap();
    assert!(plain.protected);
    assert_eq!(secret(&vault, id, custom("Plain")), "now-secret-Zq2");
    // An already protected field says nothing of the kind.
    let output = run(
        "edit",
        &database,
        &[&id.to_string(), "--protected-field", "PIN"],
        &[("KEEDEX_PROTECTED_FIELD_1", "other-Zq2")],
    );
    ok(&output);
    assert!(!text(&output.stderr).contains("not protected"));
}

#[test]
fn nothing_is_written_into_the_recycle_bin() {
    let scratch = Scratch::new("into-the-bin");
    let database = bin_database(&scratch, |_, _, _| {});
    let vault = open(&database);
    let bin = vault.recycle_bin().unwrap();
    let inside = vault
        .groups()
        .root
        .children
        .iter()
        .find(|g| g.is_recycle_bin)
        .unwrap()
        .children[0]
        .id;
    let mail = find(&vault, &["Work"], "Mail");
    let mail = mail.to_string();
    let before = bytes(&database);
    let env = [("KEEDEX_ENTRY_PASSWORD", "x")];
    let inside = inside.to_string();
    let bin = bin.to_string();
    let runs: Vec<(&str, Output)> = vec![
        ("add", run("add", &database, &["Recycle Bin/X"], &env)),
        (
            "add into a new group of the bin",
            run(
                "add",
                &database,
                &["Recycle Bin/New/X", "--create-groups"],
                &env,
            ),
        ),
        (
            "add inside the bin",
            run("add", &database, &["Recycle Bin/GoneGroup/X"], &env),
        ),
        ("mkdir", run("mkdir", &database, &["Recycle Bin/G"], &[])),
        (
            "mkdir -p",
            run("mkdir", &database, &["-p", "Recycle Bin/G/H"], &[]),
        ),
        (
            "mkdir the bin",
            run("mkdir", &database, &["Recycle Bin"], &[]),
        ),
        ("mv", run("mv", &database, &[&mail, "Recycle Bin"], &[])),
        ("mv by ID", run("mv", &database, &[&mail, &bin], &[])),
        (
            "mv inside the bin",
            run("mv", &database, &[&mail, &inside], &[]),
        ),
        (
            "edit --move-to",
            run("edit", &database, &[&mail, "--move-to", "Recycle Bin"], &[]),
        ),
    ];
    for (name, output) in &runs {
        let err = failed(output, 2);
        assert!(
            err.contains("that is the recycle bin") && err.contains("use rm to delete"),
            "{name}: {err}"
        );
        assert!(output.stdout.is_empty(), "{name}");
    }
    assert_eq!(
        bytes(&database),
        before,
        "nothing was written by any of them"
    );
    // The ordinary ways still work.
    ok(&run("mv", &database, &[&mail, "Other"], &[]));
    ok(&run("add", &database, &["Other/Fine"], &env));
}

/// Run the binary with its standard output already closed at the reader's end.
fn run_with_closed_output(mut cmd: Command) -> Output {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    // The reader goes away at once; the binary needs far longer than this to open a database.
    drop(child.stdout.take());
    child.wait_with_output().unwrap()
}

#[test]
fn output_that_cannot_be_written_after_a_save_says_what_was_saved() {
    let scratch = Scratch::new("closed-output");
    let database = scratch.empty_database();
    let cmd = keedex(&["add", db(&database), "Mail", "--generate", "--show"]);
    let output = run_with_closed_output(cmd);
    let err = failed(&output, 1);
    // The change was made, and the generated password, that only the output could carry, was
    // not delivered: both are said, and the password is not.
    assert!(err.contains("the change was saved"), "{err}");
    assert!(
        err.contains("generated password was not delivered"),
        "{err}"
    );
    let vault = open(&database);
    let id = find(&vault, &[], "Mail");
    let generated = secret(&vault, id, FieldRef::Password);
    assert!(!err.contains(&generated), "{err}");
    // The same for a command that has no secret to print.
    let cmd = keedex(&["mkdir", db(&database), "Group"]);
    let output = run_with_closed_output(cmd);
    let err = failed(&output, 1);
    assert!(err.contains("the change was saved"), "{err}");
    assert!(!err.contains("password"), "{err}");
    assert!(
        open(&database)
            .groups()
            .root
            .children
            .iter()
            .any(|g| g.name == "Group")
    );
}

#[test]
fn a_link_that_cannot_be_delivered_is_reported_and_never_printed_elsewhere() {
    let scratch = Scratch::new("closed-link");
    let (database, _) = database_with_mail(&scratch);
    let mock = Mock::start();
    let mut cmd = keedex(&["share", db(&database), "Work/Mail", "--yes"]);
    cmd.env("KEEDEX_TEST_SHARE_URL", mock.url());
    let output = run_with_closed_output(cmd);
    let err = failed(&output, 1);
    assert!(
        err.contains("a secret was uploaded to") && err.contains("could not be delivered"),
        "{err}"
    );
    // The upload did happen, and the link is nowhere in the output.
    let requests = mock.requests();
    assert_eq!(requests.len(), 1);
    assert!(
        !err.contains("http://") && !err.contains(&mock.url()),
        "{err}"
    );
    assert!(output.stdout.is_empty());
    assert_clean(&output, &["old-pass-Zq6"]);
}

#[test]
fn arguments_that_cannot_work_are_refused_before_anything_is_asked_for() {
    let scratch = Scratch::new("early-checks");
    let (database, id) = database_with_mail(&scratch);
    let before = bytes(&database);
    let entry = id.to_string();
    // Neither a master password variable nor a terminal: asking for the password would fail
    // with another message and code (or wait). Each of these is refused first, as a usage error.
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["add", "Mail", "--notes", "bad\u{1}"], "--notes holds"),
        (
            vec!["add", "Mail", "--username", "bad\u{2}"],
            "--username holds",
        ),
        (vec!["add", "Mail\u{3}"], "the title holds"),
        (
            vec!["add", "Bad\u{4}/Mail"],
            "a group name in the path holds",
        ),
        (vec!["add", "Mail", "--tag", "bad\u{5}"], "a --tag holds"),
        (vec!["add", "Mail", "--field", "a=b\u{6}"], "a field value"),
        (vec!["add", "Mail", "--field", "otp=1"], "cannot use `otp`"),
        (
            vec!["add", "Mail", "--field", "Title=1"],
            "cannot use `Title`",
        ),
        (
            vec!["add", "Mail", "--field", "A=1", "--protected-field", "A"],
            "cannot use `A`",
        ),
        (vec!["add", "Mail", "--generate=0"], "length"),
        (vec!["add", "Mail", "--generate=100000"], "length"),
        (vec!["edit", &entry, "--notes", "bad\u{1}"], "--notes holds"),
        (
            vec!["edit", &entry, "--title", "bad\u{1}"],
            "the title holds",
        ),
        (
            vec!["edit", &entry, "--field", "Title=x"],
            "cannot use `Title`",
        ),
        (
            vec!["edit", &entry, "--remove-field", "Title"],
            "cannot use `Title`",
        ),
        (
            vec!["edit", &entry, "--field", "A=1", "--remove-field", "A"],
            "cannot use `A`",
        ),
        (vec!["edit", &entry, "--generate=0"], "length"),
        (vec!["edit", &entry, "--move-to", "A//B"], "empty name"),
        (vec!["mkdir", "-p", "A//B"], "empty name"),
        (vec!["mv", &entry, "A//B"], "empty name"),
        (vec!["rmdir", "A//B"], "empty name"),
    ];
    for (args, expected) in cases {
        let mut all = vec![args[0], db(&database)];
        all.extend_from_slice(&args[1..]);
        let mut cmd = keedex(&all);
        cmd.env_remove("KEEDEX_PASSWORD");
        let output = output_within(cmd, 20);
        let err = failed(&output, 2);
        assert!(err.contains(expected), "{args:?}: {err}");
        assert!(!err.contains("cannot read the password"), "{args:?}: {err}");
        assert_eq!(bytes(&database), before, "{args:?}");
    }
    // The key file of `passwd` and the options of `share` too.
    let mut cmd = keedex(&["passwd", db(&database), "--remove-key-file"]);
    cmd.env_remove("KEEDEX_PASSWORD");
    failed(&output_within(cmd, 20), 2);
    for args in [
        [
            "share",
            db(&database),
            "Work/Mail",
            "--yes",
            "--views",
            "11",
        ],
        [
            "share",
            db(&database),
            "Work/Mail",
            "--yes",
            "--expires",
            "31d",
        ],
    ] {
        let mut cmd = keedex(&args);
        cmd.env_remove("KEEDEX_PASSWORD");
        failed(&output_within(cmd, 20), 2);
    }
}

#[test]
fn an_ambiguous_group_lists_the_ids_with_their_full_paths() {
    let scratch = Scratch::new("ambiguous-groups");
    let mut twins = Vec::new();
    let database = scratch.database(|v| {
        let root = v.groups().root.id;
        let outer = v.add_group(root, NewGroup::new("Outer")).unwrap();
        twins.push(v.add_group(outer, NewGroup::new("Twin")).unwrap());
        twins.push(v.add_group(outer, NewGroup::new("Twin")).unwrap());
        v.add_entry(root, NewEntry::new("Mail")).unwrap();
    });
    let err = failed(&run("mv", &database, &["Mail", "Outer/Twin"], &[]), 6);
    for twin in &twins {
        assert!(
            err.contains(&format!("{twin}  Outer/Twin")),
            "an ID and its full path: {err}"
        );
    }
}

/// The binary on a terminal of its own (what `script` provides), to see the confirmation that
/// `share` asks for. Only where `script` is the BSD or util-linux one; elsewhere it says it
/// checked nothing.
#[cfg(unix)]
fn on_a_terminal(args: &[&str], input: &str, env: &[(&str, &str)]) -> Option<Output> {
    let mut cmd = Command::new("script");
    if cfg!(target_os = "macos") {
        cmd.args(["-q", "/dev/null", env!("CARGO_BIN_EXE_keedex")])
            .args(args);
    } else {
        let mut line = vec![env!("CARGO_BIN_EXE_keedex").to_string()];
        line.extend(args.iter().map(|a| format!("'{a}'")));
        cmd.args(["-qec", &line.join(" "), "/dev/null"]);
    }
    own_folders(&mut cmd);
    for variable in VARIABLES {
        cmd.env_remove(variable);
    }
    cmd.env("KEEDEX_PASSWORD", PASSWORD);
    for (name, value) in env {
        cmd.env(name, value);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().ok()?;
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input.as_bytes()).ok()?;
    // `script` ends when the program does; keep our end open until then.
    let output = child.wait_with_output().ok();
    drop(stdin);
    output
}

#[cfg(unix)]
#[test]
fn the_share_confirmation_names_the_entry_the_field_and_the_server() {
    let scratch = Scratch::new("share-confirm");
    let (database, _) = database_with_mail(&scratch);
    let mock = Mock::start();
    let env = [("KEEDEX_TEST_SHARE_URL", mock.url())];
    let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
    for (field_args, expected) in [
        (vec![], "Send the password of 'Work/Mail' to 127.0.0.1:"),
        (
            vec!["--field", "PIN"],
            "Send the field 'PIN' of 'Work/Mail' to 127.0.0.1:",
        ),
        (
            vec!["--field", "notes"],
            "Send the notes of 'Work/Mail' to 127.0.0.1:",
        ),
    ] {
        let mut args = vec!["share", db(&database), "Work/Mail"];
        args.extend(field_args);
        // The answer is no: nothing is sent.
        let Some(output) = on_a_terminal(&args, "n\n", &env) else {
            println!("SKIPPED: `script` is not available; the confirmation was not checked");
            return;
        };
        let shown = text(&output.stdout);
        assert!(
            shown.contains(expected),
            "{shown}\n{}",
            text(&output.stderr)
        );
        assert!(shown.contains("[y/N]"), "{shown}");
        assert!(!shown.contains("old-pass-Zq6") && !shown.contains("old-pin-Zq6"));
    }
    assert!(mock.requests().is_empty(), "nothing was sent after a no");
}

// ---- help and exit codes -------------------------------------------------------------------

#[test]
fn help_lists_every_writing_command_the_new_exit_codes_and_the_secret_variables() {
    let output = keedex(&["--help"]).output().unwrap();
    let out = ok(&output);
    for part in [
        "  add ",
        "  edit ",
        "  rm ",
        "  rmdir ",
        "  mkdir ",
        "  mv ",
        "  passwd ",
        "  share ",
        "  7  the database file changed on disk again while it was being saved",
        "  8  another program holds the lock",
        "KEEDEX_ENTRY_PASSWORD",
        "KEEDEX_PROTECTED_FIELD_1",
        "KEEDEX_ENTRY_TOTP",
        "KEEDEX_NEW_PASSWORD",
    ] {
        assert!(out.contains(part), "{part}\n{out}");
    }
    for command in [
        "add", "edit", "rm", "rmdir", "mkdir", "mv", "passwd", "share",
    ] {
        let output = keedex(&[command, "--help"]).output().unwrap();
        let help = ok(&output);
        assert!(!help.is_empty());
        // No writing command takes a password as an argument; at most a flag that stands for one.
        assert!(!help.contains("--password <"), "{command}\n{help}");
        assert!(!help.contains("--passphrase <"), "{command}\n{help}");
        assert!(!help.contains("--totp <"), "{command}\n{help}");
    }
    // Missing arguments are usage errors.
    for args in [
        &["add"][..],
        &["edit"],
        &["rm"],
        &["share"],
        &["passwd"],
        &["mv", "db"],
    ] {
        assert_eq!(code(&keedex(args).output().unwrap()), 2, "{args:?}");
    }
}

// ---- another client ------------------------------------------------------------------------

const KEEPASSXC_CLI: &str = "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli";

/// Whether `keepassxc-cli` can be run. Where it is missing: a test fails if the environment
/// variable `KEEDEX_REQUIRE_KEEPASSXC` is `1`, and otherwise says in capital letters that it
/// checked nothing and returns `false`.
fn have_keepassxc() -> bool {
    if Path::new(KEEPASSXC_CLI).exists() {
        return true;
    }
    assert!(
        std::env::var("KEEDEX_REQUIRE_KEEPASSXC").as_deref() != Ok("1"),
        "KEEDEX_REQUIRE_KEEPASSXC=1, but {KEEPASSXC_CLI} is not installed"
    );
    let _ = writeln!(
        std::io::stderr(),
        "\n!!!!!!!! SKIPPED: {KEEPASSXC_CLI} is not installed, so a cross-tool test checked \
         NOTHING (set KEEDEX_REQUIRE_KEEPASSXC=1 to make this a failure) !!!!!!!!\n"
    );
    false
}

/// `keepassxc-cli <command> <database> <rest>`, the password on standard input.
fn xc(command: &str, database: &Path, rest: &[&str]) -> String {
    let mut child = Command::new(KEEPASSXC_CLI)
        .arg(command)
        .arg(database)
        .args(rest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "keepassxc-cli {command} {rest:?} failed: {}",
        text(&output.stderr)
    );
    text(&output.stdout)
}

#[test]
fn keepassxc_shows_the_entries_that_add_and_edit_made() {
    if !have_keepassxc() {
        return;
    }
    let scratch = Scratch::new("keepassxc");
    let database = scratch.empty_database();
    ok(&run(
        "add",
        &database,
        &[
            "Work/Mail",
            "--create-groups",
            "--username",
            "me@example.com",
            "--url",
            "https://mail.example",
            "--notes",
            "first notes",
            "--tag",
            "alpha",
            "--tag",
            "beta",
            "--field",
            "Account=ACC-9",
            "--protected-field",
            "PIN",
            "--totp",
        ],
        &[
            ("KEEDEX_ENTRY_PASSWORD", "xc-pass-1"),
            ("KEEDEX_PROTECTED_FIELD_1", "xc-pin-1"),
            ("KEEDEX_ENTRY_TOTP", "JBSWY3DPEHPK3PXP"),
        ],
    ));
    let shown = xc("show", &database, &["-s", "Work/Mail"]);
    for expected in [
        "Title: Mail",
        "UserName: me@example.com",
        "Password: xc-pass-1",
        "URL: https://mail.example",
        "Notes: first notes",
    ] {
        assert!(shown.contains(expected), "{expected:?} missing:\n{shown}");
    }
    assert_eq!(
        xc("show", &database, &["-s", "-a", "PIN", "Work/Mail"]).trim_end(),
        "xc-pin-1"
    );
    assert_eq!(
        xc("show", &database, &["-s", "-a", "Account", "Work/Mail"]).trim_end(),
        "ACC-9"
    );
    let code = xc("show", &database, &["--totp", "Work/Mail"]);
    assert!(
        code.trim_end().len() == 6 && code.trim_end().bytes().all(|b| b.is_ascii_digit()),
        "{code}"
    );

    ok(&run(
        "edit",
        &database,
        &[
            "Work/Mail",
            "--title",
            "Mail 2",
            "--username",
            "other@example.com",
            "--notes",
            "second notes",
            "--field",
            "Account=ACC-10",
            "--protected-field",
            "PIN",
            "--password",
            "--move-to",
            "/",
        ],
        &[
            ("KEEDEX_ENTRY_PASSWORD", "xc-pass-2"),
            ("KEEDEX_PROTECTED_FIELD_1", "xc-pin-2"),
        ],
    ));
    let shown = xc("show", &database, &["-s", "Mail 2"]);
    for expected in [
        "Title: Mail 2",
        "UserName: other@example.com",
        "Password: xc-pass-2",
        "Notes: second notes",
        "URL: https://mail.example",
    ] {
        assert!(shown.contains(expected), "{expected:?} missing:\n{shown}");
    }
    assert_eq!(
        xc("show", &database, &["-s", "-a", "PIN", "Mail 2"]).trim_end(),
        "xc-pin-2"
    );
    assert_eq!(
        xc("show", &database, &["-s", "-a", "Account", "Mail 2"]).trim_end(),
        "ACC-10"
    );
    // The edit left the old version in the history, and the one-time password and the group.
    let tree = xc("ls", &database, &["-R", "-f"]);
    assert!(tree.lines().any(|l| l == "Mail 2"), "{tree}");
    assert!(tree.lines().any(|l| l == "Work/"), "{tree}");
    assert!(!tree.contains("Work/Mail"), "{tree}");
    let code = xc("show", &database, &["--totp", "Mail 2"]);
    assert_eq!(code.trim_end().len(), 6, "{code}");

    // rm and mv: the recycle bin is one KeePassXC knows.
    ok(&run("mv", &database, &["Mail 2", "Work"], &[]));
    ok(&run("rm", &database, &["Work/Mail 2"], &[]));
    let tree = xc("ls", &database, &["-R", "-f"]);
    assert!(tree.lines().any(|l| l == "Recycle Bin/Mail 2"), "{tree}");
    assert!(!tree.lines().any(|l| l == "Work/Mail 2"), "{tree}");
}

/// The app and the CLI lock each other out: a save of the app's vault makes the lock file of the
/// database in the own folder, and while this process holds it, the CLI waits.
#[test]
fn a_save_waits_for_the_lock_that_the_app_holds() {
    let scratch = Scratch::new("shared-lock");
    let own = scratch.path("own");
    let database = scratch.empty_database();
    let mut app = open(&database);
    app.set_save_options(vault::SaveOptions::default().with_own_folder(Some(own.clone())));
    let root = app.groups().root.id;
    app.add_entry(root, NewEntry::new("From the app")).unwrap();
    app.save().unwrap();

    let locks: Vec<_> = std::fs::read_dir(own.join("locks"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(locks.len(), 1, "{locks:?}");
    let held = std::fs::File::open(&locks[0]).unwrap();
    held.lock().unwrap();

    let before = bytes(&database);
    let mut command = keedex(&["add", db(&database), "From the CLI", "--empty-password"]);
    command.env("KEEDEX_CONFIG_DIR", &own);
    let mut child = command.spawn().unwrap();
    thread::sleep(Duration::from_millis(1500));
    assert!(child.try_wait().unwrap().is_none(), "it waits for the lock");
    assert_eq!(bytes(&database), before);
    drop(held);
    ok(&child.wait_with_output().unwrap());
    find(&open(&database), &[], "From the CLI");
}

/// The other direction of the test above. A lock that the CLI holds can not be caught from
/// outside at a sure moment, so what is tested is what the two lock each other by: for one
/// database, the CLI and a vault of the app make the same lock file.
#[test]
fn the_cli_and_the_app_lock_the_same_file_for_a_database() {
    let scratch = Scratch::new("same-slot");
    let database = scratch.empty_database();
    let locks = |own: &Path| {
        let mut names: Vec<_> = std::fs::read_dir(own.join("locks"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        names
    };

    let cli = scratch.path("own-cli");
    let mut command = keedex(&["add", db(&database), "From the CLI", "--empty-password"]);
    command.env("KEEDEX_CONFIG_DIR", &cli);
    ok(&command.output().unwrap());

    let own = scratch.path("own-app");
    let mut app = open(&database);
    app.set_save_options(vault::SaveOptions::default().with_own_folder(Some(own.clone())));
    let root = app.groups().root.id;
    app.add_entry(root, NewEntry::new("From the app")).unwrap();
    app.save().unwrap();

    assert_eq!(locks(&cli).len(), 1);
    assert_eq!(locks(&cli), locks(&own));
}

// ---- waiting copies ------------------------------------------------------------------------

/// A database, and beside it in an own folder a copy that waits for it: a vault of the app added
/// an entry, "Unsaved in the app", and could not save it. The database and the own folder.
fn waiting_copy(scratch: &Scratch) -> (PathBuf, PathBuf) {
    let (database, own) = database_with_saved(scratch);
    keep_copy(&database, &own);
    (database, own)
}

/// A database with the entry "Saved", and the own folder to be used with it.
fn database_with_saved(scratch: &Scratch) -> (PathBuf, PathBuf) {
    let database = scratch.database(|vault| {
        let root = vault.groups().root.id;
        vault.add_entry(root, NewEntry::new("Saved")).unwrap();
    });
    (database, scratch.path("own"))
}

/// The copy of [`waiting_copy`], made for a database that exists already.
fn keep_copy(database: &Path, own: &Path) {
    let mut app = open(database);
    app.set_save_options(vault::SaveOptions::default().with_own_folder(Some(own.to_path_buf())));
    let root = app.groups().root.id;
    app.add_entry(root, NewEntry::new("Unsaved in the app"))
        .unwrap();
    assert!(app.keep_waiting_copy().unwrap());
    assert_eq!(copies(own).len(), 1);
}

/// The waiting copies in the own folder.
fn copies(own: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(own.join("unsaved"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "kdbx"))
        .collect()
}

/// Every regular file in `folder` and in the folders below it.
fn files_below(folder: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            files_below(&entry.path(), found);
        } else if kind.is_file() {
            found.push(entry.path());
        }
    }
}

/// Run `keedex <command> <database> <rest...>` with the own folder `own`.
fn run_with_own(own: &Path, command: &str, database: &Path, rest: &[&str]) -> Output {
    let mut args = vec![command, db(database)];
    args.extend_from_slice(rest);
    keedex(&args)
        .env("KEEDEX_CONFIG_DIR", own)
        .output()
        .unwrap()
}

#[test]
fn a_writing_command_takes_in_what_waits_and_saves_it() {
    let scratch = Scratch::new("waiting-add");
    let (database, own) = waiting_copy(&scratch);
    ok(&run_with_own(
        &own,
        "add",
        &database,
        &["From the CLI", "--empty-password"],
    ));
    let saved = open(&database);
    find(&saved, &[], "Saved");
    find(&saved, &[], "Unsaved in the app");
    find(&saved, &[], "From the CLI");
    assert_eq!(copies(&own), Vec::<PathBuf>::new());
}

#[test]
fn passwd_takes_in_what_waits_before_the_key_changes() {
    let scratch = Scratch::new("waiting-passwd");
    let (database, own) = waiting_copy(&scratch);
    let mut args = keedex(&["passwd", db(&database)]);
    ok(&args
        .env("KEEDEX_CONFIG_DIR", &own)
        .env("KEEDEX_NEW_PASSWORD", "the-new-one")
        .output()
        .unwrap());

    let saved = Vault::open(&database, &Credentials::password("the-new-one")).unwrap();
    find(&saved, &[], "Saved");
    find(&saved, &[], "Unsaved in the app");
    assert_eq!(copies(&own), Vec::<PathBuf>::new());

    // No file, beside the database or in the own folder, opens with the old password.
    let old = Credentials::password(PASSWORD);
    let mut files = Vec::new();
    files_below(&scratch.0, &mut files);
    assert!(files.contains(&database), "{files:?}");
    for file in files {
        assert!(
            Vault::from_bytes(&bytes(&file), &old).is_err(),
            "{} opens with the old password",
            file.display()
        );
    }
}

#[test]
fn passwd_takes_in_what_was_kept_while_it_waited_for_the_new_password() {
    let scratch = Scratch::new("waiting-passwd-late");
    let (database, own) = database_with_saved(&scratch);
    // The new password is a line of standard input, which is not written yet.
    let mut child = keedex(&["passwd", db(&database)])
        .env("KEEDEX_CONFIG_DIR", &own)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    // So that the command has normally opened the file when the copy is made. The sleep only
    // makes the test fail if the copies are taken in right after the open: with them taken in
    // after the new password was read, it passes whatever the timing.
    thread::sleep(Duration::from_millis(300));
    keep_copy(&database, &own);
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"the-new-one\n")
        .unwrap();
    ok(&child.wait_with_output().unwrap());

    let saved = Vault::open(&database, &Credentials::password("the-new-one")).unwrap();
    find(&saved, &[], "Saved");
    find(&saved, &[], "Unsaved in the app");
    assert_eq!(copies(&own), Vec::<PathBuf>::new());
}

/// A command, its arguments, and what it says on standard output and standard error when nothing
/// waits and when a copy waited.
type Unchanged = (
    &'static str,
    &'static [&'static str],
    [&'static str; 2],
    [&'static str; 2],
);

/// The commands that turn out to change nothing. `mkdir` prints the group's ID besides.
const UNCHANGED: [Unchanged; 3] = [
    (
        "edit",
        &["Saved", "--title", "Saved"],
        ["nothing changed; the database was not saved\n", ""],
        [
            "nothing changed; unsaved changes from the app were saved\n",
            "",
        ],
    ),
    (
        "mv",
        &["Saved", "/"],
        ["nothing changed; the entry is there already\n", ""],
        [
            "nothing changed; unsaved changes from the app were saved\n",
            "",
        ],
    ),
    (
        "mkdir",
        &["-p", "Here"],
        [
            "",
            "keedex: the group exists already; nothing changed, so the database was not saved\n",
        ],
        [
            "",
            "keedex: nothing changed; unsaved changes from the app were saved\n",
        ],
    ),
];

/// A database with the entry "Saved" and the group "Here"; the group's ID and the own folder.
fn database_with_saved_and_group(scratch: &Scratch) -> (PathBuf, PathBuf, String) {
    let (database, own) = database_with_saved(scratch);
    let mut vault = open(&database);
    let root = vault.groups().root.id;
    let group = vault.add_group(root, NewGroup::new("Here")).unwrap();
    vault.save().unwrap();
    (database, own, group.to_string())
}

/// Run one of [`UNCHANGED`] and compare both outputs exactly.
fn run_unchanged(
    own: &Path,
    database: &Path,
    group: &str,
    command: &str,
    rest: &[&str],
    [out, err]: [&str; 2],
) {
    let output = run_with_own(own, command, database, rest);
    let out = match command {
        "mkdir" => format!("{group}\n"),
        _ => out.to_string(),
    };
    assert_eq!(ok(&output), out, "{command}");
    assert_eq!(text(&output.stderr), err, "{command}");
}

#[test]
fn a_writing_command_that_changes_nothing_saves_what_waits() {
    for (command, rest, _, lines) in UNCHANGED {
        let scratch = Scratch::new(&format!("waiting-unchanged-{command}"));
        let (database, own, group) = database_with_saved_and_group(&scratch);
        keep_copy(&database, &own);
        run_unchanged(&own, &database, &group, command, rest, lines);
        let list = ok(&run_with_own(&own, "list", &database, &[]));
        assert!(list.contains("Unsaved in the app"), "{command}: {list}");
        assert_eq!(copies(&own), Vec::<PathBuf>::new(), "{command}");
    }
}

#[test]
fn with_nothing_waiting_a_command_that_changes_nothing_leaves_the_file() {
    for (command, rest, lines, _) in UNCHANGED {
        let scratch = Scratch::new(&format!("waiting-none-{command}"));
        let (database, own, group) = database_with_saved_and_group(&scratch);
        let before = bytes(&database);
        run_unchanged(&own, &database, &group, command, rest, lines);
        assert_eq!(bytes(&database), before, "{command}");
    }
}

#[test]
fn a_copy_that_the_file_holds_already_goes_and_the_old_line_stays() {
    for (command, rest, lines, _) in UNCHANGED {
        let scratch = Scratch::new(&format!("waiting-held-{command}"));
        let (database, own, group) = database_with_saved_and_group(&scratch);
        keep_copy(&database, &own);
        // A command saves what the copy holds and deletes it; the copy is then put back.
        let waiting = copies(&own);
        let kept = bytes(&waiting[0]);
        ok(&run_with_own(&own, "mkdir", &database, &["Other"]));
        std::fs::write(&waiting[0], kept).unwrap();
        let before = bytes(&database);
        run_unchanged(&own, &database, &group, command, rest, lines);
        assert_eq!(bytes(&database), before, "{command}");
        assert_eq!(copies(&own), Vec::<PathBuf>::new(), "{command}");
    }
}

/// Keep a copy and cut it short: the header opens with this password, the data does not, so it
/// is not taken for one of another key.
fn keep_damaged_copy(database: &Path, own: &Path) -> PathBuf {
    keep_copy(database, own);
    let copy = copies(own).remove(0);
    let mut short = bytes(&copy);
    short.truncate(short.len() - 40);
    std::fs::write(&copy, short).unwrap();
    copy
}

/// `passwd` to "the-new-one" is refused and changes nothing.
fn refused_passwd(own: &Path, database: &Path) {
    let before = bytes(database);
    let waiting: Vec<_> = copies(own).iter().map(|c| (c.clone(), bytes(c))).collect();
    let output = keedex(&["passwd", db(database)])
        .env("KEEDEX_CONFIG_DIR", own)
        .env("KEEDEX_NEW_PASSWORD", "the-new-one")
        .output()
        .unwrap();
    assert_eq!(
        failed(&output, 1),
        "keedex: unsaved changes from the app could not be read; the password was not changed. \
         Open the database in Keedex and try again.\n"
    );
    assert_eq!(text(&output.stdout), "");
    assert_eq!(bytes(database), before);
    open(database);
    assert!(Vault::open(database, &Credentials::password("the-new-one")).is_err());
    assert_eq!(copies(own).len(), waiting.len());
    for (copy, kept) in waiting {
        assert_eq!(bytes(&copy), kept);
    }
}

#[test]
fn passwd_refuses_over_a_copy_that_cannot_be_read() {
    let scratch = Scratch::new("waiting-passwd-damaged");
    let (database, own) = database_with_saved(&scratch);
    keep_damaged_copy(&database, &own);
    refused_passwd(&own, &database);
}

#[test]
fn passwd_refuses_when_one_of_the_copies_cannot_be_read() {
    let scratch = Scratch::new("waiting-passwd-one-damaged");
    let (database, own) = database_with_saved(&scratch);
    let damaged = keep_damaged_copy(&database, &own);
    // A good one beside it, made while the damaged one is out of the way.
    let aside = scratch.path("aside");
    std::fs::rename(&damaged, &aside).unwrap();
    keep_copy(&database, &own);
    let good = copies(&own).remove(0);
    let name = good.file_name().unwrap().to_str().unwrap();
    let second = good.with_file_name(name.replace("-0000000001-", "-0000000002-"));
    std::fs::rename(&good, second).unwrap();
    std::fs::rename(&aside, &damaged).unwrap();
    assert_eq!(copies(&own).len(), 2);
    refused_passwd(&own, &database);
}

#[test]
fn another_writing_command_goes_on_over_a_copy_that_cannot_be_read() {
    let scratch = Scratch::new("waiting-add-damaged");
    let (database, own) = database_with_saved(&scratch);
    let damaged = keep_damaged_copy(&database, &own);
    let kept = bytes(&damaged);
    ok(&run_with_own(
        &own,
        "add",
        &database,
        &["From the CLI", "--empty-password"],
    ));
    find(&open(&database), &[], "From the CLI");
    assert_eq!(bytes(&damaged), kept);
}

#[test]
fn a_command_that_changes_nothing_fails_when_what_waited_cannot_be_saved() {
    let scratch = Scratch::new("waiting-unchanged-read-only");
    let (database, own, _) = database_with_saved_and_group(&scratch);
    keep_copy(&database, &own);
    let before = bytes(&database);
    let waiting = copies(&own);
    let kept = bytes(&waiting[0]);
    let writable = std::fs::metadata(&database).unwrap().permissions();
    let mut read_only = writable.clone();
    read_only.set_readonly(true);
    // The save refuses a file without write permission, whoever runs it.
    std::fs::set_permissions(&database, read_only).unwrap();
    let output = run_with_own(&own, "mkdir", &database, &["-p", "Here"]);
    std::fs::set_permissions(&database, writable).unwrap();

    // The code of a file that cannot be read or written.
    let error = failed(&output, 4);
    assert!(error.starts_with("keedex: cannot access "), "{error}");
    assert!(error.ends_with(": the file is read-only\n"), "{error}");
    assert_eq!(text(&output.stdout), "");
    assert_eq!(bytes(&database), before);
    assert_eq!(copies(&own), waiting);
    assert_eq!(bytes(&waiting[0]), kept);
}

#[test]
fn a_reading_command_leaves_what_waits() {
    let scratch = Scratch::new("waiting-read");
    let (database, own) = waiting_copy(&scratch);
    let before = bytes(&database);
    let waiting = copies(&own);
    let out = ok(&run_with_own(&own, "list", &database, &[]));
    assert!(out.contains("Saved"), "{out}");
    assert!(!out.contains("Unsaved in the app"), "{out}");
    assert_eq!(bytes(&database), before);
    assert_eq!(copies(&own), waiting);
}
