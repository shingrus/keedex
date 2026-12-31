//! The command line when the database file changed under it: a save finds a file it did not
//! read, merges it into what it has, says so on standard error and goes on saving.
//!
//! **How a run gets a stale copy.** A run of the binary opens the database, makes its change and
//! saves, all in one process, so two runs one after the other never see a changed file. Two
//! things make it happen without any hook in the program:
//!
//! * a run whose secret comes from standard input (an `add` without `KEEDEX_ENTRY_PASSWORD`)
//!   opens the database first and only then waits for the password to be typed. The test starts
//!   it, lets it open the file, runs another command to the end, and only then writes the
//!   password: the run saves a file that is not the one it read. (The program prints nothing
//!   while it waits, so the test cannot see that it has opened the file; it waits a while and, if
//!   the run turns out not to have been stale, tries again with a longer wait.)
//! * two runs started at the same moment, which the last test does a number of times.
//!
//! Exit code 7 (the file changed *again* during the save) cannot be made on purpose, and is not
//! tested beyond the text of `--help`.
//!
//! Databases have the cheap key derivation of a sample, so that every run takes milliseconds.
//! Nothing under `samples/` is written. No network.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::Duration;

use vault::{Credentials, EntryId, FieldRef, Filter, Vault};

const PASSWORD: &str = "keedex-test";

// ---- helpers -------------------------------------------------------------------------------

/// A scratch directory under the system temp dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("keedex-merge-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, file: &str) -> PathBuf {
        self.0.join(file)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The bytes of an empty database called `name` with the key derivation of a sample (cheap).
fn cheap_database(name: &str) -> Vec<u8> {
    let sample = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../samples/keepass2/keepassrs-kdbx41-aes.kdbx");
    let cheap = kdbx::open(
        &std::fs::read(sample).unwrap(),
        &Credentials::password("demopass"),
    )
    .unwrap();
    let mut db = kdbx::new_database(name);
    db.config.kdf_config = cheap.config.kdf_config.clone();
    kdbx::save(&db, &Credentials::password(PASSWORD)).unwrap()
}

/// A cheap database in `dir` with the entries `titles` in its root group.
fn database_with(dir: &Path, titles: &[&str]) -> PathBuf {
    let path = dir.join("db.kdbx");
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(&path, cheap_database("Merge")).unwrap();
    if !titles.is_empty() {
        let mut vault = open(&path);
        let root = vault.groups().root.id;
        for title in titles {
            vault
                .add_entry(root, vault::NewEntry::new(*title).with_password("seed-pw"))
                .unwrap();
        }
        vault.save().unwrap();
    }
    path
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

const SUITE: &str = "merge";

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

/// `keedex add <database> <title>` with the entry's password in the environment.
fn add(database: &Path, title: &str) -> Command {
    let mut command = keedex(&["add", db(database), title]);
    command.env("KEEDEX_ENTRY_PASSWORD", format!("pw-{title}"));
    command
}

/// `keedex add <database> <title>` that waits for the password of the entry on standard input.
fn add_waiting(database: &Path, title: &str) -> Child {
    let mut command = keedex(&["add", db(database), title]);
    command.stdin(Stdio::piped());
    command.spawn().unwrap()
}

/// Deliver the line a waiting run was waiting for, and wait for it to end.
fn finish(mut child: Child, input: &str) -> Output {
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

fn ok(output: &Output) -> String {
    assert_eq!(code(output), 0, "{}", text(&output.stderr));
    text(&output.stdout)
}

fn open(path: &Path) -> Vault {
    Vault::open(path, &Credentials::password(PASSWORD)).unwrap()
}

/// The titles of the entries (the recycle bin included), sorted.
fn titles(path: &Path) -> Vec<String> {
    let vault = open(path);
    let root = vault.groups().root.id;
    let mut titles: Vec<String> = vault
        .entries(Filter::InGroupDeep(root))
        .into_iter()
        .map(|e| e.title)
        .collect();
    titles.sort();
    titles
}

/// The lines of standard error that say a save merged the file on disk.
fn merge_lines(output: &Output) -> Vec<String> {
    text(&output.stderr)
        .lines()
        .filter(|line| line.starts_with("keedex: merged "))
        .map(str::to_owned)
        .collect()
}

/// `keedex: merged N change(s) from the file on disk`, with the conflicts after a `;` if there
/// are any. Returns N.
fn check_merge_line(line: &str) -> usize {
    let rest = line
        .strip_prefix("keedex: merged ")
        .unwrap_or_else(|| panic!("not a merge line: {line:?}"));
    let (number, rest) = rest
        .split_once(' ')
        .unwrap_or_else(|| panic!("no number in {line:?}"));
    let changes: usize = number
        .parse()
        .unwrap_or_else(|_| panic!("not a number in {line:?}"));
    let noun = if changes == 1 { "change" } else { "changes" };
    let rest = rest
        .strip_prefix(noun)
        .unwrap_or_else(|| panic!("{changes} {noun} expected in {line:?}"));
    let tail = rest
        .strip_prefix(" from the file on disk")
        .unwrap_or_else(|| panic!("the text after the number in {line:?}"));
    assert!(
        tail.is_empty() || tail.starts_with("; "),
        "the end of {line:?}"
    );
    changes
}

/// What the file under the database name is made of: no temporary file of a failed save is left.
fn assert_no_leftovers(dir: &Path) {
    let leftovers: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".keedex-") && name.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "left behind: {leftovers:?}");
}

/// Run a scenario in which a run that waits on standard input finds the database changed when it
/// saves. For each wait in turn (a longer one when the run was not yet waiting), a fresh database
/// is made by `prepare`, the waiting run is started by `start`, `meanwhile` changes the database,
/// and the run is given `input` and finishes. `settled` says whether the outcome is that of a
/// stale run; the first that is, is returned (with the database it happened to).
fn stale_run(
    scratch: &Scratch,
    prepare: impl Fn(&Path) -> PathBuf,
    start: impl Fn(&Path) -> Child,
    input: &str,
    mut meanwhile: impl FnMut(&Path),
    settled: impl Fn(&Output) -> bool,
) -> (PathBuf, Output) {
    let mut last = None;
    for (attempt, wait) in [300u64, 600, 1200, 2400, 4800].into_iter().enumerate() {
        let database = prepare(&scratch.path(&format!("attempt-{attempt}")));
        let child = start(&database);
        thread::sleep(Duration::from_millis(wait));
        meanwhile(&database);
        let output = finish(child, input);
        if settled(&output) {
            return (database, output);
        }
        last = Some(output);
    }
    let output = last.unwrap();
    panic!(
        "the waiting run never found the file changed; the last one: exit {}\n{}",
        code(&output),
        text(&output.stderr)
    );
}

// ---- in turn -------------------------------------------------------------------------------

#[test]
fn two_runs_one_after_the_other_keep_both_changes_and_say_nothing_about_a_merge() {
    let scratch = Scratch::new("turn");
    let database = database_with(&scratch.path("a"), &["Base"]);
    let first = add(&database, "One").output().unwrap();
    let id_one = ok(&first);
    let second = add(&database, "Two").output().unwrap();
    let id_two = ok(&second);
    for output in [&first, &second] {
        assert!(merge_lines(output).is_empty(), "{}", text(&output.stderr));
        assert!(
            !text(&output.stderr).contains("merged"),
            "{}",
            text(&output.stderr)
        );
    }
    assert_eq!(titles(&database), ["Base", "One", "Two"]);
    // each printed the id of its own entry
    let vault = open(&database);
    for (id, title) in [(id_one, "One"), (id_two, "Two")] {
        let id: EntryId = id.trim_end().parse().unwrap();
        assert_eq!(vault.entry(id).unwrap().summary.title, title);
    }
}

#[test]
fn a_run_with_nothing_to_change_says_nothing_about_a_merge_either() {
    let scratch = Scratch::new("nothing");
    let database = database_with(&scratch.path("a"), &["Base"]);
    let output = keedex(&["mkdir", db(&database), "Base2"]).output().unwrap();
    ok(&output);
    let again = keedex(&["mkdir", db(&database), "Base2", "-p"])
        .output()
        .unwrap();
    assert_eq!(code(&again), 0, "{}", text(&again.stderr));
    assert!(merge_lines(&again).is_empty(), "{}", text(&again.stderr));
}

// ---- a stale run ---------------------------------------------------------------------------

#[test]
fn a_run_that_finds_the_file_changed_merges_it_says_so_and_keeps_both_changes() {
    let scratch = Scratch::new("stale");
    let (database, output) = stale_run(
        &scratch,
        |dir| database_with(dir, &["Base"]),
        |database| add_waiting(database, "Slow"),
        "pw-Slow\n",
        |database| {
            // another run adds an entry and saves, while the first one waits for its password
            ok(&add(database, "Fast").output().unwrap());
        },
        |output| !merge_lines(output).is_empty(),
    );
    ok(&output);
    let lines = merge_lines(&output);
    assert_eq!(lines.len(), 1, "{}", text(&output.stderr));
    // what came from the file: the one entry that the other run added
    assert_eq!(check_merge_line(&lines[0]), 1, "{}", lines[0]);
    assert!(!lines[0].contains("both sides"), "{}", lines[0]);
    assert_eq!(titles(&database), ["Base", "Fast", "Slow"]);
    // the run printed the id of its own entry, which is in the file
    let id: EntryId = text(&output.stdout).trim_end().parse().unwrap();
    let vault = open(&database);
    assert_eq!(vault.entry(id).unwrap().summary.title, "Slow");
    assert_eq!(
        vault.reveal(id, &FieldRef::Password).unwrap().expose(),
        "pw-Slow"
    );
    // The file that was replaced was another run's: no copy of it is made.
    let mut names: Vec<_> = std::fs::read_dir(database.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["db.kdbx"]);
}

/// A time of the file on disk more than a day in the future is not trusted, and the run says
/// so on one line of its own, whatever else the merge did.
#[test]
fn a_time_of_the_file_in_the_future_is_not_trusted_and_the_run_says_so() {
    let scratch = Scratch::new("future");
    let (database, output) = stale_run(
        &scratch,
        |dir| database_with(dir, &["Base"]),
        |database| add_waiting(database, "Slow"),
        "pw-Slow\n",
        |database| {
            // another program saved the file with a record of a deletion in the year 3000
            let bytes = std::fs::read(database).unwrap();
            let credentials = Credentials::password(PASSWORD);
            let mut db = kdbx::open(&bytes, &credentials).unwrap();
            let year_3000 = year_3000();
            db.deleted_objects
                .insert(uuid::Uuid::from_u128(0xdead), Some(year_3000));
            std::fs::write(database, kdbx::save(&db, &credentials).unwrap()).unwrap();
        },
        |output| text(&output.stderr).contains("lie more than a day in the future"),
    );
    ok(&output);
    let stderr = text(&output.stderr);
    let warnings: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("in the future"))
        .collect();
    assert_eq!(warnings.len(), 1, "{stderr}");
    assert_eq!(
        warnings[0],
        "keedex: warning: 1 time(s) of the file on disk lie more than a day in the future and were not trusted",
        "{stderr}"
    );
    assert_eq!(titles(&database), ["Base", "Slow"]);
}

/// A file whose compression another program changed is merged, the run says so on one line of its
/// own, and what it saves has the other program's compression.
#[test]
fn a_compression_another_program_chose_is_said_and_kept() {
    let scratch = Scratch::new("protection");
    let (database, output) = stale_run(
        &scratch,
        |dir| database_with(dir, &["Base"]),
        |database| add_waiting(database, "Slow"),
        "pw-Slow\n",
        |database| {
            let bytes = std::fs::read(database).unwrap();
            let credentials = Credentials::password(PASSWORD);
            let mut db = kdbx::open(&bytes, &credentials).unwrap();
            db.config.compression_config = kdbx::CompressionConfig::None;
            std::fs::write(database, kdbx::save(&db, &credentials).unwrap()).unwrap();
        },
        |output| text(&output.stderr).contains("were changed by another program"),
    );
    ok(&output);
    let stderr = text(&output.stderr);
    let lines: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("another program"))
        .collect();
    assert_eq!(
        lines,
        [
            "keedex: the key derivation or cipher settings of the file on disk were changed by another program and are kept"
        ],
        "{stderr}"
    );
    let saved = kdbx::open(
        &std::fs::read(&database).unwrap(),
        &Credentials::password(PASSWORD),
    )
    .unwrap();
    assert_eq!(
        saved.config.compression_config,
        kdbx::CompressionConfig::None
    );
    assert_eq!(titles(&database), ["Base", "Slow"]);
}

/// The year 3000 as the time of a record in a database.
fn year_3000() -> chrono::NaiveDateTime {
    chrono::DateTime::from_timestamp(32_503_680_000, 0)
        .unwrap()
        .naive_utc()
}

#[test]
fn an_entry_changed_on_both_sides_is_named_in_the_merge_line() {
    let scratch = Scratch::new("conflict");
    let (database, output) = stale_run(
        &scratch,
        |dir| database_with(dir, &["Shared"]),
        |database| {
            let mut command = keedex(&["edit", db(database), "Shared", "--password"]);
            command.stdin(Stdio::piped());
            command.spawn().unwrap()
        },
        "slow-pw\n",
        |database| {
            // the other run changes the notes of the same entry in the meantime
            ok(&keedex(&[
                "edit",
                db(database),
                "Shared",
                "--notes",
                "from the fast run",
            ])
            .output()
            .unwrap());
        },
        |output| !merge_lines(output).is_empty(),
    );
    ok(&output);
    let lines = merge_lines(&output);
    assert_eq!(lines.len(), 1, "{}", text(&output.stderr));
    let vault = open(&database);
    let id = vault.entries(Filter::All)[0].id;
    assert!(check_merge_line(&lines[0]) >= 1, "{}", lines[0]);
    assert!(
        lines[0].contains("1 entry differed and the version that lost was put in the history (the history limit applies to it from now on): ")
            && lines[0].ends_with(&id.to_string()),
        "{}",
        lines[0]
    );
    // One side's change is the entry and the other's is in its history (the unit is the entry).
    let view = vault.entry(id).unwrap();
    assert_eq!(view.summary.title, "Shared");
    let slow_won = vault.reveal(id, &FieldRef::Password).unwrap().expose() == "slow-pw";
    let fast_won = view.notes == "from the fast run";
    assert!(slow_won != fast_won, "one side's version is the entry");
    assert!(
        !view.history.is_empty(),
        "the other version is in the history"
    );
}

// ---- the file cannot be merged -------------------------------------------------------------

#[test]
fn a_file_whose_master_key_changed_is_refused_with_exit_3_and_nothing_is_written() {
    let scratch = Scratch::new("key");
    let mut after_other = Vec::new();
    let (database, output) = stale_run(
        &scratch,
        |dir| database_with(dir, &["Base"]),
        |database| add_waiting(database, "Slow"),
        "pw-Slow\n",
        |database| {
            // another run changes the master password while the first one waits
            let mut command = keedex(&["passwd", db(database)]);
            command.env("KEEDEX_NEW_PASSWORD", "another-master-password");
            ok(&command.output().unwrap());
            after_other = std::fs::read(database).unwrap();
        },
        |output| code(output) == 3 && text(&output.stderr).contains("not merged"),
    );
    let message = text(&output.stderr);
    assert!(
        message
            .trim_end()
            .ends_with("the file on disk was not merged and nothing was written"),
        "{message}"
    );
    assert!(merge_lines(&output).is_empty(), "{message}");
    // the file is what the other run wrote, byte for byte, and nothing is left behind
    assert_eq!(std::fs::read(&database).unwrap(), after_other);
    assert_no_leftovers(database.parent().unwrap());
    let vault = Vault::open(&database, &Credentials::password("another-master-password")).unwrap();
    let root = vault.groups().root.id;
    let titles: Vec<String> = vault
        .entries(Filter::InGroupDeep(root))
        .into_iter()
        .map(|e| e.title)
        .collect();
    assert_eq!(titles, ["Base"]);
}

#[test]
fn another_database_or_a_damaged_file_is_refused_with_exit_4_and_nothing_is_written() {
    for (name, replacement) in [
        ("other database", cheap_database("Somebody else's")),
        ("damaged file", b"this is not a database".to_vec()),
    ] {
        let scratch = Scratch::new(&format!("refused-{}", name.replace(' ', "-")));
        let (database, output) = stale_run(
            &scratch,
            |dir| database_with(dir, &["Base"]),
            |database| add_waiting(database, "Slow"),
            "pw-Slow\n",
            |database| std::fs::write(database, &replacement).unwrap(),
            |output| code(output) == 4 && text(&output.stderr).contains("not merged"),
        );
        let message = text(&output.stderr);
        assert!(
            message
                .trim_end()
                .ends_with("the file on disk was not merged and nothing was written"),
            "{name}: {message}"
        );
        assert!(!text(&output.stdout).contains('-'), "no id was printed");
        assert_eq!(
            std::fs::read(&database).unwrap(),
            replacement,
            "{name}: the file is what was put there"
        );
        assert_no_leftovers(database.parent().unwrap());
    }
}

// ---- at the same moment --------------------------------------------------------------------

#[test]
fn two_runs_started_together_keep_both_entries_and_every_merge_line_has_its_form() {
    let scratch = Scratch::new("together");
    let database = database_with(&scratch.path("a"), &["Base"]);
    let rounds = 6;
    let mut expected = vec!["Base".to_owned()];
    let mut merges = 0;
    for round in 0..rounds {
        let names = [format!("A{round}"), format!("B{round}")];
        let children: Vec<Child> = names
            .iter()
            .map(|title| add(&database, title).spawn().unwrap())
            .collect();
        let outputs: Vec<Output> = children
            .into_iter()
            .map(|child| child.wait_with_output().unwrap())
            .collect();
        for (title, output) in names.iter().zip(&outputs) {
            let mut output = output.clone();
            // Only the codes the manual lists for a file that changes: 7 (it changed again while
            // being saved) and 8 (the lock was held for a long time) mean nothing was written; the
            // command is run again until it works.
            let mut tries = 0;
            while matches!(code(&output), 7 | 8) {
                tries += 1;
                assert!(
                    tries <= 5,
                    "{title}: still refused\n{}",
                    text(&output.stderr)
                );
                assert!(
                    text(&output.stderr).contains("nothing was written"),
                    "{}",
                    text(&output.stderr)
                );
                output = add(&database, title).output().unwrap();
            }
            assert_eq!(code(&output), 0, "{title}: {}", text(&output.stderr));
            // whatever line mentions a merge is a merge line, in the form that is documented
            for line in text(&output.stderr)
                .lines()
                .filter(|l| l.contains("merged"))
            {
                assert!(line.starts_with("keedex: merged "), "{title}: {line}");
            }
            for line in merge_lines(&output) {
                // the run that merged the other one's entry took over exactly that
                assert_eq!(check_merge_line(&line), 1, "{title}: {line}");
                merges += 1;
            }
            expected.push(title.clone());
        }
        expected.sort();
        assert_eq!(
            titles(&database),
            expected,
            "round {round}: both entries, and nothing twice"
        );
    }
    // The file ends up with everything. That a merge happened at least once is what the
    // concurrency is for (a run that starts late finds nothing to merge); with the key derivation
    // of a sample and six rounds a run that opened the file before the other one saved is
    // certain for practical purposes.
    eprintln!("{merges} runs in {rounds} rounds merged the file of the other");
    assert!(
        merges >= 1,
        "no run in {rounds} rounds found the file changed: the merge was not exercised"
    );
    assert_no_leftovers(database.parent().unwrap());
}

// ---- the manual ----------------------------------------------------------------------------

#[test]
fn help_describes_exit_code_7_as_a_change_during_the_save_and_names_the_merge_line() {
    let output = keedex(&["--help"]).output().unwrap();
    let help = ok(&output);
    for part in [
        "  7  the database file changed on disk again while it was being saved: nothing was written",
        "A file that changed since it was read is merged",
        "`keedex: merged N changes from the file on disk` is printed to standard error",
        "  3  wrong password or key file",
        "master key of the file on disk was changed by",
    ] {
        assert!(help.contains(part), "{part}\n{help}");
    }
    // the old wording is gone
    assert!(
        !help.contains("the database file changed on disk since it was read"),
        "{help}"
    );
}
