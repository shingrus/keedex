//! The built binary, run on a throwaway sample database. The password reaches it the way
//! scripts give it: the `KEEDEX_PASSWORD` environment variable. No network is involved.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const ENTRY: &str = "Accounts/TOTP and custom fields";

fn sample() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../samples/keepassxc/xml-rich.kdbx")
}

const SUITE: &str = "cli";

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

fn keedex(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_keedex"));
    own_folders(&mut command);
    command
        .args(args)
        .env("KEEDEX_PASSWORD", "keedex-test")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn run(args: &[&str]) -> Output {
    keedex(args).output().unwrap()
}

fn on_sample(command: &str, rest: &[&str]) -> Output {
    let database = sample();
    let mut args = vec![command, database.to_str().unwrap()];
    args.extend_from_slice(rest);
    run(&args)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn list_still_works() {
    let output = on_sample("list", &[]);
    assert_eq!(output.status.code(), Some(0));
    let out = text(&output.stdout);
    assert!(
        out.lines()
            .any(|l| l.starts_with("Accounts/TOTP and custom fields\ttester\t"))
    );
    // Four columns: path, user name, URL and the ID, which names the entry.
    assert!(out.lines().all(|l| l.split('\t').count() == 4), "{out}");
    let line = out
        .lines()
        .find(|l| l.starts_with("Accounts/TOTP and custom fields\t"))
        .unwrap();
    let id = line.rsplit('\t').next().unwrap();
    let shown = text(&on_sample("show", &[id, "--reveal", "username"]).stdout);
    assert_eq!(shown, "tester\n");
    assert!(out.lines().all(|l| {
        l.rsplit('\t')
            .next()
            .is_some_and(|id| id.len() == 36 && id.matches('-').count() == 4)
    }));
}

#[test]
fn show_prints_the_fields_and_no_secret() {
    let output = on_sample("show", &[ENTRY]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let out = text(&output.stdout);
    assert!(out.contains("Title:      TOTP and custom fields"), "{out}");
    assert!(out.contains("User name:  tester"));
    assert!(out.lines().any(|l| l == "  Account ID: ACC-0042"), "{out}");
    assert!(out.contains("Password:   ********"));
    assert!(out.contains("TOTP:       yes"));
    assert!(out.lines().any(|l| l == "History:    2 versions"), "{out}");
    for secret in [
        "current-password",
        "oldest-password",
        "older-password",
        "1111-2222",
        "JBSWY3DPEHPK3PXP",
        "second line", // the notes are protected in this sample
    ] {
        assert!(!out.contains(secret), "{secret} leaked:\n{out}");
    }
    assert!(!text(&output.stderr).contains("current-password"));
    // Protected fields show the fixed placeholder, whatever their length.
    let placeholders: Vec<_> = out.lines().filter(|l| l.ends_with(": ********")).collect();
    assert!(
        placeholders.iter().any(|l| l.contains("Recovery codes")),
        "{out}"
    );
    assert!(placeholders.iter().any(|l| l.contains("otp")), "{out}");
}

#[test]
fn show_by_id_gives_the_same_entry() {
    let by_path = text(&on_sample("show", &[ENTRY]).stdout);
    let id = by_path
        .lines()
        .find_map(|l| l.strip_prefix("ID:         "))
        .unwrap()
        .to_string();
    let by_id = on_sample("show", &[&id]);
    assert_eq!(by_id.status.code(), Some(0));
    assert_eq!(text(&by_id.stdout), by_path);
}

#[test]
fn show_reveal_piped_prints_exactly_the_value() {
    let output = on_sample("show", &[ENTRY, "--reveal", "password"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(output.stdout, b"current-password\n");
    assert!(output.stderr.is_empty());

    // Custom fields, with and without protection, and a value with a line break: raw.
    let output = on_sample("show", &[ENTRY, "--reveal", "Account ID"]);
    assert_eq!(output.stdout, b"ACC-0042\n");
    let output = on_sample("show", &[ENTRY, "--reveal", "Recovery codes"]);
    assert_eq!(output.stdout, b"1111-2222\n3333-4444\n");
    let output = on_sample("show", &[ENTRY, "--reveal", "username"]);
    assert_eq!(output.stdout, b"tester\n");
    let output = on_sample("show", &[ENTRY, "--reveal", "notes"]);
    assert_eq!(
        output.stdout,
        b"Notes with <angle> & ampersand\nsecond line\ttabbed\n"
    );
}

#[test]
fn totp_prints_a_code_and_the_seconds() {
    let output = on_sample("totp", &[ENTRY]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let out = text(&output.stdout);
    let code = out.strip_suffix('\n').unwrap();
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|b| b.is_ascii_digit()), "{code}");
    let err = text(&output.stderr);
    assert!(err.contains("valid for") && err.contains("second"), "{err}");
}

#[test]
fn totp_without_configuration_is_not_found() {
    let list = text(&on_sample("list", &[]).stdout);
    let title = list
        .lines()
        .map(|l| l.split('\t').next().unwrap())
        .find(|p| *p != ENTRY && !p.contains("Legacy") && !p.contains("Recycle"))
        .unwrap()
        .to_string();
    let output = on_sample("totp", &[&title]);
    assert_eq!(output.status.code(), Some(5), "{title}");
    assert!(
        text(&output.stderr).contains("no one-time password"),
        "{}",
        text(&output.stderr)
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn generate_prints_one_password_per_line() {
    let output = run(&["generate", "--length", "32", "--count", "5"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let out = text(&output.stdout);
    let lines: Vec<_> = out.lines().collect();
    assert_eq!(lines.len(), 5);
    assert!(lines.iter().all(|l| l.chars().count() == 32), "{out}");
    assert!(out.ends_with('\n'));
    let distinct: std::collections::HashSet<_> = lines.iter().collect();
    assert_eq!(distinct.len(), 5);
    assert!(output.stderr.is_empty());
}

#[test]
fn generate_options_and_entropy() {
    let output = run(&[
        "generate",
        "--no-symbols",
        "--no-upper",
        "--no-lower",
        "--length",
        "12",
        "--entropy",
    ]);
    assert_eq!(output.status.code(), Some(0));
    let out = text(&output.stdout);
    assert_eq!(out.trim_end().len(), 12);
    assert!(out.trim_end().bytes().all(|b| b.is_ascii_digit()));
    let err = text(&output.stderr);
    assert!(err.contains("bits"), "{err}");
    // The entropy figure is not on standard output.
    assert!(!out.contains("bits"));
}

#[test]
fn exit_codes() {
    // Wrong password.
    let database = sample();
    let output = keedex(&["list", database.to_str().unwrap()])
        .env("KEEDEX_PASSWORD", "not-the-password")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(text(&output.stderr).contains("wrong password"));
    assert!(!text(&output.stderr).contains("not-the-password"));

    // No such entry, and no such field.
    let output = on_sample("show", &["Accounts/No such entry"]);
    assert_eq!(output.status.code(), Some(5));
    assert!(output.stdout.is_empty());
    let output = on_sample("show", &[ENTRY, "--reveal", "No such field"]);
    assert_eq!(output.status.code(), Some(5));
    assert!(output.stdout.is_empty());
    let output = on_sample("show", &["00000000-0000-0000-0000-000000000001"]);
    assert_eq!(output.status.code(), Some(5));

    // A missing file, and a file that is not a database.
    let output = run(&["list", "/no/such/file.kdbx"]);
    assert_eq!(output.status.code(), Some(4));
    let junk = std::env::temp_dir().join(format!("keedex-junk-{}.kdbx", std::process::id()));
    std::fs::write(&junk, b"this is not a database").unwrap();
    let output = run(&["list", junk.to_str().unwrap()]);
    std::fs::remove_file(&junk).unwrap();
    assert_eq!(output.status.code(), Some(4), "{}", text(&output.stderr));

    // Usage errors.
    assert_eq!(run(&["show"]).status.code(), Some(2));
    assert_eq!(run(&["generate", "--length", "0"]).status.code(), Some(2));
    assert_eq!(
        run(&[
            "generate",
            "--no-upper",
            "--no-lower",
            "--no-digits",
            "--no-symbols"
        ])
        .status
        .code(),
        Some(2)
    );
    assert_eq!(run(&["frobnicate"]).status.code(), Some(2));
}

#[test]
fn help_lists_the_exit_codes() {
    let output = run(&["--help"]);
    assert_eq!(output.status.code(), Some(0));
    let out = text(&output.stdout);
    assert!(
        out.contains("Exit codes:") && out.contains("usage error"),
        "{out}"
    );
    assert!(out.contains("KEEDEX_PASSWORD"), "{out}");
    for command in ["show", "totp", "generate"] {
        assert_eq!(run(&[command, "--help"]).status.code(), Some(0));
    }
}

// ---- databases built for the test -----------------------------------------------------------

use std::path::Path;

/// A scratch directory under the system temp dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("keedex-cli-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, file: &str) -> PathBuf {
        self.0.join(file)
    }

    /// A database with the password `keedex-test`.
    fn database(&self, edit: impl FnOnce(&mut kdbx::Database)) -> PathBuf {
        self.database_with(&kdbx::Credentials::password("keedex-test"), edit)
    }

    fn database_with(
        &self,
        credentials: &kdbx::Credentials,
        edit: impl FnOnce(&mut kdbx::Database),
    ) -> PathBuf {
        let mut db = kdbx::new_database("Built");
        edit(&mut db);
        let path = self.path("built.kdbx");
        std::fs::write(&path, kdbx::save(&db, credentials).unwrap()).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn on(database: &Path, command: &str, rest: &[&str]) -> Output {
    let mut args = vec![command, database.to_str().unwrap()];
    args.extend_from_slice(rest);
    run(&args)
}

fn add_entry(db: &mut kdbx::Database, fields: &[(&str, &str)]) {
    let mut root = db.root_mut();
    let mut entry = root.add_entry();
    for (name, value) in fields {
        entry.set_unprotected(*name, *value);
    }
}

fn id_of(database: &Path, entry: &str) -> String {
    let out = text(&on(database, "show", &[entry]).stdout);
    out.lines()
        .find_map(|l| l.strip_prefix("ID:         "))
        .unwrap_or_else(|| panic!("{out}"))
        .to_string()
}

#[test]
fn reveal_aliases_always_mean_the_standard_fields() {
    let scratch = Scratch::new("reveal");
    let database = scratch.database(|db| {
        add_entry(
            db,
            &[
                ("Title", "Dual"),
                ("UserName", "std-user"),
                ("Password", "std-pw"),
                ("URL", "https://std.example"),
                ("password", "custom-pw"),
                ("url", "custom-url"),
            ],
        );
        add_entry(
            db,
            &[
                ("Title", "Plain"),
                ("Password", "plain-pw"),
                ("URL", "https://plain.example"),
                ("Account ID", "ACC"),
            ],
        );
    });
    let with = |flag: &str, entry: &str, field: &str| {
        let output = on(&database, "show", &[entry, flag, field]);
        (output.status.code(), text(&output.stdout))
    };
    let reveal = |entry: &str, field: &str| with("--reveal", entry, field);
    let custom = |entry: &str, field: &str| with("--reveal-field", entry, field);
    // A script that types `password` gets the password, whatever custom fields exist.
    for alias in ["password", "Password", "PASSWORD"] {
        assert_eq!(
            reveal("Dual", alias),
            (Some(0), "std-pw\n".into()),
            "{alias}"
        );
    }
    for alias in ["url", "URL", "Url"] {
        assert_eq!(
            reveal("Dual", alias),
            (Some(0), "https://std.example\n".into()),
            "{alias}"
        );
    }
    assert_eq!(reveal("Dual", "username"), (Some(0), "std-user\n".into()));
    assert_eq!(reveal("Plain", "password"), (Some(0), "plain-pw\n".into()));
    // A standard field the entry lacks is empty; any other name is a custom field, exactly.
    assert_eq!(reveal("Plain", "notes"), (Some(0), "\n".into()));
    assert_eq!(reveal("Plain", "Account ID"), (Some(0), "ACC\n".into()));
    assert_eq!(reveal("Plain", "account id").0, Some(5));
    assert_eq!(reveal("Plain", "nothing").0, Some(5));
    // `--reveal-field` is always the custom field of exactly that name.
    assert_eq!(custom("Dual", "password"), (Some(0), "custom-pw\n".into()));
    assert_eq!(custom("Dual", "url"), (Some(0), "custom-url\n".into()));
    assert_eq!(custom("Plain", "Account ID"), (Some(0), "ACC\n".into()));
    // The exact standard names are not custom fields; nor is a custom field the entry lacks.
    for name in ["Password", "URL", "Title", "UserName", "Notes"] {
        let (code, out) = custom("Dual", name);
        assert_eq!((code, out.as_str()), (Some(5), ""), "{name}");
    }
    assert_eq!(custom("Plain", "password").0, Some(5));
    // The two options exclude each other.
    let output = on(
        &database,
        "show",
        &["Dual", "--reveal", "password", "--reveal-field", "password"],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

#[test]
fn show_says_one_version_in_the_singular() {
    let scratch = Scratch::new("history");
    let database = scratch.database(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected("Title", "Edited");
        e.edit_tracking(|e| e.set_unprotected("UserName", "later"));
        add_entry(db, &[("Title", "Fresh")]);
    });
    let out = text(&on(&database, "show", &["Edited"]).stdout);
    assert!(out.lines().any(|l| l == "History:    1 version"), "{out}");
    let out = text(&on(&database, "show", &["Fresh"]).stdout);
    assert!(out.lines().any(|l| l == "History:    0 versions"), "{out}");
}

#[test]
fn an_ambiguous_path_exits_6_and_lists_the_ids() {
    let scratch = Scratch::new("ambiguous");
    let database = scratch.database(|db| {
        add_entry(db, &[("Title", "Twin"), ("UserName", "one")]);
        add_entry(db, &[("Title", "Twin"), ("UserName", "two")]);
    });
    let output = on(&database, "show", &["Twin"]);
    assert_eq!(output.status.code(), Some(6));
    assert!(output.stdout.is_empty());
    let err = text(&output.stderr);
    assert!(err.contains("matches 2 entries"), "{err}");
    assert!(err.contains("one") && err.contains("two"), "{err}");
    assert!(!err.contains('\t'), "{err}");
    // The IDs it printed name the entries.
    let ids: Vec<&str> = err
        .lines()
        .skip(1)
        .map(|l| l.split_whitespace().next().unwrap())
        .collect();
    assert_eq!(ids.len(), 2);
    for (id, user) in ids.iter().zip(["one", "two"]) {
        let shown = text(&on(&database, "show", &[id, "--reveal", "username"]).stdout);
        assert!(shown == "one\n" || shown == "two\n", "{shown} {user}");
    }
    assert_eq!(
        run(&["totp", database.to_str().unwrap(), "Twin"])
            .status
            .code(),
        Some(6)
    );
}

#[test]
fn a_key_file_sample_opens_with_its_key() {
    let database =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../samples/keepassxc/keyfile.kdbx");
    let key = database.with_extension("key");
    let output = run(&[
        "list",
        database.to_str().unwrap(),
        "-k",
        key.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(text(&output.stdout).starts_with("Keyfile entry\t"));
    // Without the key file, or with another one, it is the wrong credentials.
    assert_eq!(
        run(&["list", database.to_str().unwrap()]).status.code(),
        Some(3)
    );
    let other = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../samples/keepass2/gokeepasslib-keyfile.key");
    let output = run(&[
        "list",
        database.to_str().unwrap(),
        "-k",
        other.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(3));
    // A key file that cannot be read is a file problem.
    let missing = run(&["list", database.to_str().unwrap(), "-k", "/no/such/key"]);
    assert_eq!(missing.status.code(), Some(4));
    let dir = run(&[
        "list",
        database.to_str().unwrap(),
        "-k",
        env!("CARGO_MANIFEST_DIR"),
    ]);
    assert_eq!(dir.status.code(), Some(4), "{}", text(&dir.stderr));
}

#[test]
fn a_key_file_only_database_needs_no_password() {
    let scratch = Scratch::new("keyonly");
    let key = scratch.path("the.key");
    std::fs::write(&key, b"just some bytes used as a key file").unwrap();
    let credentials = kdbx::Credentials::key_file(std::fs::read(&key).unwrap());
    let database = scratch.database_with(&credentials, |db| add_entry(db, &[("Title", "Only")]));
    let (d, k) = (database.to_str().unwrap(), key.to_str().unwrap());
    // `KEEDEX_PASSWORD` is ignored with `--no-password`, whatever it holds.
    let output = keedex(&["list", d, "-k", k, "--no-password"])
        .env("KEEDEX_PASSWORD", "ignored")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(text(&output.stdout).starts_with("Only\t"));
    // `--no-password` without a key file is a usage error.
    let output = run(&["list", d, "--no-password"]);
    assert_eq!(output.status.code(), Some(2), "{}", text(&output.stderr));
}

#[test]
fn an_entry_in_the_recycle_bin_is_reached_by_its_id() {
    let vault = vault::Vault::open(sample(), &vault::Credentials::password("keedex-test")).unwrap();
    let bin = vault.recycle_bin().unwrap();
    let id = vault.entries(vault::Filter::InGroup(bin))[0].id;
    let database = sample();
    let shown = on(
        &database,
        "show",
        &[&id.to_string(), "--reveal", "password"],
    );
    assert_eq!(shown.status.code(), Some(0), "{}", text(&shown.stderr));
    assert_eq!(shown.stdout, b"bin-pw\n");
    // `list` does not show it.
    assert!(!text(&on(&database, "list", &[]).stdout).contains("Recycle"));
}

#[test]
fn an_entry_with_a_protected_title_is_named_by_id_only() {
    let scratch = Scratch::new("protected");
    let database = scratch.database(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_protected("Title", "Secret title");
        e.set_unprotected("UserName", "in-root");
        let mut group = root.add_group();
        group.name = "Grp".into();
        let mut inner = group.add_entry();
        inner.set_protected("Title", "Other secret");
        let mut e = group.add_entry();
        e.set_unprotected("Title", "");
    });
    let list = text(&on(&database, "list", &[]).stdout);
    assert!(
        !list.contains("Secret title") && !list.contains("Other secret"),
        "{list}"
    );
    // `list` prints the placeholder for the hidden title, like `show`'s Path line, and the ID
    // last: that is how the entry is named.
    let hidden_lines: Vec<Vec<&str>> = list
        .lines()
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|c| c[0].ends_with("********"))
        .collect();
    assert_eq!(hidden_lines.len(), 2, "{list}");
    assert!(hidden_lines.iter().all(|c| c.len() == 4), "{list}");
    let in_root = hidden_lines.iter().find(|c| c[0] == "********").unwrap();
    assert_eq!(in_root[1], "in-root");
    let listed_id = in_root[3].to_string();
    assert!(hidden_lines.iter().any(|c| c[0] == "Grp/********"));
    let by_listed_id = on(&database, "show", &[&listed_id, "--reveal", "username"]);
    assert_eq!(by_listed_id.stdout, b"in-root\n");
    // The summary title is blank, and no path reaches the entry in the root or in `Grp`.
    for path in ["", "********", "Grp/********"] {
        let output = on(&database, "show", &[path]);
        assert_eq!(output.status.code(), Some(5), "{path:?}");
    }
    // `Grp/` is the path of the unprotected entry with an empty title, and of it alone: the
    // protected one next to it is not a second match.
    assert_eq!(on(&database, "show", &["Grp/"]).status.code(), Some(0));
    // By ID the entry shows, with a path that has no leading slash in the root.
    let id = {
        let vault =
            vault::Vault::open(&database, &vault::Credentials::password("keedex-test")).unwrap();
        vault
            .entries(vault::Filter::All)
            .iter()
            .find(|e| e.username == "in-root")
            .unwrap()
            .id
            .to_string()
    };
    let out = text(&on(&database, "show", &[&id]).stdout);
    assert!(out.lines().any(|l| l == "Path:       ********"), "{out}");
    assert!(out.lines().any(|l| l == "Title:      ********"), "{out}");
    assert!(!out.contains("Secret title"));
}

#[test]
fn a_malformed_escape_in_a_path_is_a_usage_error() {
    for path in ["Accounts/bad\\x", "trailing\\", "\\u{zz}"] {
        let output = on_sample("show", &[path]);
        assert_eq!(output.status.code(), Some(2), "{path}");
        assert!(output.stdout.is_empty());
        let err = text(&output.stderr);
        assert!(
            err.contains("neither an entry ID nor a valid path"),
            "{err}"
        );
        // Echoed as typed: the backslashes are not doubled.
        assert!(err.contains(&format!("`{path}`")), "{err}");
    }
}

#[test]
fn the_entry_argument_is_echoed_as_typed_with_controls_neutralised() {
    let output = on_sample("show", &["Accounts/a\\\\b"]);
    assert_eq!(output.status.code(), Some(5));
    assert!(
        text(&output.stderr).contains("no entry `Accounts/a\\\\b`"),
        "{}",
        text(&output.stderr)
    );

    let output = on_sample("show", &["Accounts/\u{1b}[31m\u{202e}x\u{200b}"]);
    assert_eq!(output.status.code(), Some(5));
    let err = text(&output.stderr);
    assert!(
        err.contains("`Accounts/\\u{1B}[31m\\u{202E}x\\u{200B}`"),
        "{err}"
    );
    assert!(!err.chars().any(|c| c.is_control() && c != '\n'), "{err:?}");

    // A path in an I/O error is neutralised too.
    let output = run(&["list", "/no/such/\u{1b}[31mdir/file.kdbx"]);
    assert_eq!(output.status.code(), Some(4));
    let err = text(&output.stderr);
    assert!(err.contains("\\u{1B}[31m"), "{err:?}");
    assert!(!err.chars().any(|c| c.is_control() && c != '\n'), "{err:?}");
}

#[test]
fn invisible_characters_are_escaped_by_list_and_round_trip_through_paths() {
    let scratch = Scratch::new("invisible");
    let title = "zero\u{200B}width\u{202E}rtl\u{FEFF}\u{2028}x";
    let database = scratch.database(|db| {
        {
            let mut root = db.root_mut();
            let mut entry = root.add_entry();
            entry.set_unprotected("Title", title);
            // Protected, as a password is in a real file: the writer leaves the characters XML
            // cannot hold (ESC here) out of text that is not.
            entry.set_protected("Password", "p\u{1B}w\\z");
            entry.set_unprotected("-", "");
        }
        add_entry(db, &[("Title", "-odd")]);
    });
    let list = text(&on(&database, "list", &[]).stdout);
    let printed = list
        .lines()
        .find(|l| l.starts_with("zero"))
        .unwrap()
        .split('\t')
        .next()
        .unwrap();
    assert_eq!(printed, "zero\\u{200B}width\\u{202E}rtl\\u{FEFF}\\u{2028}x");
    // What `list` printed names the entry.
    let output = on(&database, "show", &[printed, "--reveal", "password"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    // Piped, the value is exact: raw ESC and a backslash.
    assert_eq!(output.stdout, "p\u{1B}w\\z\n".as_bytes());
    // A path that begins with `-` needs `--`.
    assert_eq!(
        on(&database, "show", &["--", "-odd"]).status.code(),
        Some(0)
    );
    assert_eq!(on(&database, "show", &["-odd"]).status.code(), Some(2));
}

#[test]
fn an_argument_that_is_an_entry_id_wins_over_a_title_that_looks_like_it() {
    let scratch = Scratch::new("lookalike");
    let database = scratch.database(|db| add_entry(db, &[("Title", "Real"), ("UserName", "real")]));
    let id = id_of(&database, "Real");
    // Add a second entry whose title is the first one's ID, keeping the IDs of the file.
    let credentials = kdbx::Credentials::password("keedex-test");
    let mut db = kdbx::open(&std::fs::read(&database).unwrap(), &credentials).unwrap();
    add_entry(&mut db, &[("Title", &id), ("UserName", "decoy")]);
    std::fs::write(&database, kdbx::save(&db, &credentials).unwrap()).unwrap();

    // The ID of an existing entry names that entry, not the entry titled like it.
    let output = on(&database, "show", &[&id, "--reveal", "username"]);
    assert_eq!(output.stdout, b"real\n");
    // The decoy can be named by its own ID.
    let list = text(&on(&database, "list", &[]).stdout);
    assert!(list.lines().any(|l| l.starts_with(&id)), "{list}");
    let decoy_id = {
        let vault =
            vault::Vault::open(&database, &vault::Credentials::password("keedex-test")).unwrap();
        vault
            .entries(vault::Filter::All)
            .iter()
            .find(|e| e.username == "decoy")
            .unwrap()
            .id
            .to_string()
    };
    let output = on(&database, "show", &[&decoy_id, "--reveal", "username"]);
    assert_eq!(output.stdout, b"decoy\n");
}

#[test]
fn an_invalid_totp_configuration_is_a_plain_failure() {
    let scratch = Scratch::new("badtotp");
    let database = scratch.database(|db| {
        add_entry(
            db,
            &[("Title", "Broken"), ("otp", "this is !!! not base32")],
        );
        add_entry(db, &[("Title", "Bare")]);
    });
    let output = on(&database, "totp", &["Broken"]);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(output.stdout.is_empty());
    let err = text(&output.stderr);
    assert!(
        err.contains("configuration of this entry cannot be used"),
        "{err}"
    );
    assert!(err.contains("base32") && !err.contains("this is"), "{err}");
    // No configuration at all is "not found".
    assert_eq!(on(&database, "totp", &["Bare"]).status.code(), Some(5));
    // `show` still works and says the entry has a configuration.
    let out = text(&on(&database, "show", &["Broken"]).stdout);
    assert!(out.contains("TOTP:       yes"), "{out}");
}

// ---- the password, and the reader going away -------------------------------------------------

#[test]
fn the_database_is_checked_before_the_password_is_asked_for() {
    let output = keedex(&["list", "/no/such/file.kdbx"])
        .env_remove("KEEDEX_PASSWORD")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(4), "{}", text(&output.stderr));
    assert!(
        !text(&output.stderr).contains("Password"),
        "{}",
        text(&output.stderr)
    );
    // A directory is no database either.
    let dir = env!("CARGO_MANIFEST_DIR");
    let output = keedex(&["list", dir])
        .env_remove("KEEDEX_PASSWORD")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(4), "{}", text(&output.stderr));
    // Neither is a missing key file, which is reported before the prompt too.
    let database = sample();
    let output = keedex(&["list", database.to_str().unwrap(), "-k", "/no/such/key"])
        .env_remove("KEEDEX_PASSWORD")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(4));
    assert!(!text(&output.stderr).contains("Password"));
}

#[test]
fn an_empty_password_variable_is_an_empty_password() {
    let database = sample();
    // Not a prompt (which would fail without a terminal, with exit code 1): a wrong password.
    let output = keedex(&["list", database.to_str().unwrap()])
        .env("KEEDEX_PASSWORD", "")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{}", text(&output.stderr));
}

#[cfg(unix)]
#[test]
fn a_password_variable_that_is_not_utf8_is_a_usage_error() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let database = sample();
    let output = keedex(&["list", database.to_str().unwrap()])
        .env("KEEDEX_PASSWORD", OsStr::from_bytes(b"pass\xff\xfeword"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("UTF-8"));
    assert!(output.stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn no_password_does_not_even_read_a_password_variable_that_is_not_utf8() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let scratch = Scratch::new("keyonly-env");
    let key = scratch.path("the.key");
    std::fs::write(&key, b"just some bytes used as a key file").unwrap();
    let credentials = kdbx::Credentials::key_file(std::fs::read(&key).unwrap());
    let database = scratch.database_with(&credentials, |db| add_entry(db, &[("Title", "Only")]));
    let (d, k) = (database.to_str().unwrap(), key.to_str().unwrap());
    let junk = OsStr::from_bytes(b"pass\xff\xfeword");
    let output = keedex(&["list", d, "-k", k, "--no-password"])
        .env("KEEDEX_PASSWORD", junk)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(text(&output.stdout).starts_with("Only\t"));
    // Without `--no-password` the same value is the usage error it always was.
    let output = keedex(&["list", d, "-k", k])
        .env("KEEDEX_PASSWORD", junk)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{}", text(&output.stderr));
}

#[test]
fn a_malformed_escape_fails_before_the_database_is_opened() {
    // No password in the environment and no terminal: opening the database would try to ask for
    // one and fail with code 1. A usage error (2) means nothing was opened and nothing asked.
    let database = sample();
    for command in ["show", "totp"] {
        for path in ["Accounts/bad\\x", "trailing\\", "\\u{zz}"] {
            let output = keedex(&[command, database.to_str().unwrap(), path])
                .env_remove("KEEDEX_PASSWORD")
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(2), "{command} {path}");
            let err = text(&output.stderr);
            assert!(
                err.contains("neither an entry ID nor a valid path"),
                "{err}"
            );
            assert!(
                !err.contains("Password") && !err.contains("cannot read"),
                "{err}"
            );
            assert!(output.stdout.is_empty());
        }
    }
    // A valid path (or ID) is not refused up front: it gets as far as the password.
    let output = keedex(&["show", database.to_str().unwrap(), "Accounts/Nothing"])
        .env("KEEDEX_PASSWORD", "wrong")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
}

/// Run `args` with the reading end of standard output already closed, as `| true` does.
fn run_with_stdout_closed(args: &[&str]) -> (Option<i32>, String, String) {
    use std::io::Read;
    let mut child = keedex(args).spawn().unwrap();
    drop(child.stdout.take());
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    let status = child.wait().unwrap();
    (status.code(), String::new(), err)
}

#[test]
fn a_pipe_closed_before_anything_was_delivered_is_a_quiet_failure() {
    let database = sample();
    let d = database.to_str().unwrap();
    // `set -o pipefail; keedex ... | true` must not look like success.
    for args in [
        vec!["totp", d, ENTRY],
        vec!["show", d, ENTRY, "--reveal", "password"],
        vec!["show", d, ENTRY],
        vec!["list", d],
    ] {
        let (code, _, err) = run_with_stdout_closed(&args);
        assert_eq!(code, Some(1), "{args:?}: {err}");
        assert!(err.is_empty(), "{args:?}: {err}");
    }
}

/// Run `args`, read one line of its output, close the pipe, and return what the process did.
fn close_the_pipe_after_one_line(args: &[&str]) -> (Option<i32>, String, String) {
    use std::io::{BufRead, BufReader, Read};
    let mut child = keedex(args).spawn().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut first = String::new();
    stdout.read_line(&mut first).unwrap();
    drop(stdout);
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    let status = child.wait().unwrap();
    (status.code(), first, err)
}

#[test]
fn a_closed_pipe_ends_generate_quietly() {
    let (code, first, err) =
        close_the_pipe_after_one_line(&["generate", "--count", "10000", "--length", "100"]);
    assert_eq!(first.trim_end().len(), 100);
    assert_eq!(code, Some(0), "{err}");
    assert!(err.is_empty(), "{err}");
}

#[test]
fn a_closed_pipe_ends_list_quietly() {
    let scratch = Scratch::new("pipe");
    let database = scratch.database(|db| {
        for i in 0..4000 {
            add_entry(
                db,
                &[("Title", &format!("Entry number {i} {}", "x".repeat(80)))],
            );
        }
    });
    let (code, first, err) = close_the_pipe_after_one_line(&["list", database.to_str().unwrap()]);
    assert!(first.starts_with("Entry number"), "{first}");
    assert_eq!(code, Some(0), "{err}");
    assert!(err.is_empty(), "{err}");
}

// ---- --allow-kdf and key derivation settings that cannot be used ------------------------------

use sha2::{Digest, Sha256};

/// A KDBX 4 sample (Argon2d, 1 MiB, 2 passes, 2 lanes) with numeric KDF parameters rewritten
/// (`M` memory in bytes, `I` iterations, `P` lanes) and the hash of the header made right, as
/// `crates/vault/tests/limits.rs` does. The HMAC after it is stale, so the key is wrong
/// whatever it is: a file that gets past the limits ends at the password check.
fn crafted(changes: &[(&str, u64)]) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../samples/keepass2/gokeepasslib-kdbx41.kdbx");
    let data = std::fs::read(path).unwrap();
    let mut header = data[..12].to_vec();
    let mut pos = 12;
    loop {
        let field_type = data[pos];
        let len = u32::from_le_bytes(data[pos + 1..pos + 5].try_into().unwrap()) as usize;
        let mut value = data[pos + 5..pos + 5 + len].to_vec();
        pos += 5 + len;
        if field_type == 11 {
            // A variant dictionary: version, then (type, key, value) entries, then 0.
            let mut out = value[..2].to_vec();
            let mut at = 2;
            while value[at] != 0 {
                let value_type = value[at];
                let key_len =
                    u32::from_le_bytes(value[at + 1..at + 5].try_into().unwrap()) as usize;
                let key = value[at + 5..at + 5 + key_len].to_vec();
                let at2 = at + 5 + key_len;
                let value_len =
                    u32::from_le_bytes(value[at2..at2 + 4].try_into().unwrap()) as usize;
                let mut entry = value[at2 + 4..at2 + 4 + value_len].to_vec();
                at = at2 + 4 + value_len;
                if let Some((_, new)) = changes.iter().find(|(k, _)| k.as_bytes() == key) {
                    entry = match entry.len() {
                        8 => new.to_le_bytes().to_vec(),
                        4 => u32::try_from(*new).unwrap().to_le_bytes().to_vec(),
                        n => panic!("parameter has {n} bytes"),
                    };
                }
                out.push(value_type);
                out.extend_from_slice(&(key.len() as u32).to_le_bytes());
                out.extend_from_slice(&key);
                out.extend_from_slice(&(entry.len() as u32).to_le_bytes());
                out.extend_from_slice(&entry);
            }
            out.push(0);
            value = out;
        }
        header.push(field_type);
        header.extend_from_slice(&(value.len() as u32).to_le_bytes());
        header.extend_from_slice(&value);
        if field_type == 0 {
            break;
        }
    }
    let hash = Sha256::digest(&header);
    header.extend_from_slice(&hash);
    header.extend_from_slice(&data[pos + 32..]);
    header
}

fn crafted_file(scratch: &Scratch, changes: &[(&str, u64)]) -> PathBuf {
    let path = scratch.path("crafted.kdbx");
    std::fs::write(&path, crafted(changes)).unwrap();
    path
}

#[test]
fn a_file_over_a_limit_is_refused_with_a_hint_and_opens_with_allow_kdf() {
    let scratch = Scratch::new("allow-kdf");
    // 65 lanes of 1 MiB: one over the default limit, and cheap to actually run.
    let database = crafted_file(&scratch, &[("P", 65)]);
    let d = database.to_str().unwrap();
    for command in ["list", "show", "totp"] {
        let mut args = vec![command, d];
        if command != "list" {
            args.push("x");
        }
        let output = run(&args);
        assert_eq!(output.status.code(), Some(4), "{command}");
        let err = text(&output.stderr);
        assert!(
            err.contains("65 lanes") && err.contains("limit of 64 lanes"),
            "{err}"
        );
        assert!(
            err.trim_end()
                .ends_with("run again with --allow-kdf to open it anyway"),
            "{err}"
        );
        assert!(!err.contains("note:"), "{err}");
        assert!(output.stdout.is_empty());
        // With the flag it gets as far as the password check: the header was altered, so the
        // key is wrong, which is exit code 3 and not a refusal.
        args.push("--allow-kdf");
        let output = run(&args);
        let err = text(&output.stderr);
        assert_eq!(output.status.code(), Some(3), "{command}: {err}");
        let lines: Vec<_> = err.lines().collect();
        assert_eq!(
            lines[0],
            "note: this database asks for Argon2d with 1 MiB of memory, 2 passes and 65 lanes"
        );
        assert!(err.contains("wrong password"), "{err}");
        assert!(!err.contains("allow-kdf"), "{err}");
    }
}

#[test]
fn allow_kdf_on_an_ordinary_database_prints_the_note_and_works() {
    let output = on_sample("list", &["--allow-kdf"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let err = text(&output.stderr);
    assert_eq!(err.lines().count(), 1, "{err}");
    assert!(err.starts_with("note: this database asks for "), "{err}");
    assert!(err.contains("memory") || err.contains("rounds"), "{err}");
    assert!(
        text(&output.stdout)
            .lines()
            .any(|l| l.starts_with("Accounts/TOTP and custom fields\t"))
    );
    // Without the flag there is no note.
    assert!(on_sample("list", &[]).stderr.is_empty());
    // It is an option of show and totp as well.
    let output = on_sample("show", &[ENTRY, "--allow-kdf", "--reveal", "password"]);
    assert_eq!(output.stdout, b"current-password\n");
}

#[test]
fn key_derivation_settings_that_cannot_be_used_are_one_clean_error() {
    const TIB: u64 = 1 << 40;
    let scratch = Scratch::new("unusable");
    for (what, changes) in [
        ("8 TiB", vec![("M", 8 * TIB)]),
        ("2^33 passes", vec![("I", 1 << 33)]),
    ] {
        let database = crafted_file(&scratch, &changes);
        let d = database.to_str().unwrap();
        for extra in [None, Some("--allow-kdf")] {
            let mut args = vec!["list", d];
            args.extend(extra);
            let output = run(&args);
            let err = text(&output.stderr);
            assert_eq!(output.status.code(), Some(4), "{what} {extra:?}: {err}");
            assert!(output.stdout.is_empty());
            assert!(
                err.contains(
                    "the key derivation settings of this database cannot be used: Argon2d with "
                ),
                "{err}"
            );
            assert!(
                !err.contains("KdfConfig") && !err.contains("too expensive"),
                "{err}"
            );
            assert!(!err.contains("run again with --allow-kdf"), "{err}");
            assert_eq!(err.contains("note:"), extra.is_some(), "{err}");
        }
        // With the flag the answer comes before the password is asked for: no variable and no
        // terminal, and still exit code 4, not the failure of a prompt.
        let output = keedex(&["list", d, "--allow-kdf"])
            .env_remove("KEEDEX_PASSWORD")
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(4),
            "{what}: {}",
            text(&output.stderr)
        );
    }
}
