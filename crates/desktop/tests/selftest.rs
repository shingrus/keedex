//! Runs the real window through its own self-test (see `src/selftest.rs`). It needs a display
//! and a logged-in desktop session, so it is ignored by default, and the self-test is a cargo
//! feature that a normal build does not have:
//!
//! `cargo test -p keedex-desktop --features selftest --test selftest -- --ignored --nocapture`
//!
//! The tests overwrite the system clipboard (they copy a password).
#![cfg(feature = "selftest")]

use std::process::Command;

use vault::{Credentials, Filter, NewEntry, NewGroup, Vault};

const PASSWORD: &str = "selftest-password";

/// The demo database of `examples/make_demo_vault.rs` (the screens of the mockup: groups, tags,
/// codes, notes, an attachment, a bin), included here so that the window self-test can rely on
/// its contents (`KEEDEX_DESKTOP_DEMO=1`). The example's own `main` is not used here.
#[allow(dead_code)]
#[path = "../examples/make_demo_vault.rs"]
mod demo_vault;

/// A folder that only this run uses: its name is new every time (not only the process id, which a
/// killed run can leave behind), nothing of an earlier run is in it, and it is removed when the
/// test ends, also when it fails, also when a scenario left a part of it read-only.
struct TestDir(std::path::PathBuf);

impl TestDir {
    fn new(kind: &str) -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let path = std::env::temp_dir().join(format!(
            "keedex-desktop-{kind}-{}-{nanos:08x}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        assert!(!path.exists(), "{path:?} is not new");
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl std::ops::Deref for TestDir {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl AsRef<std::path::Path> for TestDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        make_writable(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Let every folder under `dir` (and `dir`) be written and read again, so that it can be removed.
fn make_writable(dir: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                make_writable(&entry.path());
            }
        }
    }
}

/// Run the app to its end, its messages going to a file in `dir` as they come (so that a run
/// that seems stuck can be read while it is), and return how it ended and what it said.
fn run_app(command: &mut Command, dir: &std::path::Path) -> (std::process::ExitStatus, String) {
    let file = dir.join("app-stderr.log");
    let out = std::fs::File::create(&file).unwrap();
    let status = command
        .stdout(std::process::Stdio::null())
        .stderr(out)
        .status()
        .expect("the app starts");
    (status, std::fs::read_to_string(&file).unwrap_or_default())
}

/// The window self-tests of every checkout on this machine take turns: they use the one display and
/// the one clipboard, and a second run at the same time (another worktree, another session) makes
/// the first one fail in ways that look like bugs. The lock is a file in the temporary folder, and
/// is let go when the test ends or the process dies. The holder writes its process id into it, and
/// a run that waits longer than [`GuiTurn::PATIENCE`] fails and names the holder. The display is
/// woken when the turn starts (see [`wake_display`]).
struct GuiTurn(std::fs::File);

impl GuiTurn {
    const PATIENCE: std::time::Duration = std::time::Duration::from_secs(15 * 60);

    fn wait() -> Self {
        use std::io::Write;
        let path = std::env::temp_dir().join("keedex-desktop-gui-selftest.lock");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .expect("the turn file can be opened");
        let started = std::time::Instant::now();
        let mut said = false;
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) => {
                    let holder = std::fs::read_to_string(&path).unwrap_or_default();
                    let holder = holder.trim();
                    if started.elapsed() > Self::PATIENCE {
                        panic!(
                            "the window self-tests did not get their turn in {} minutes: {} is \
                             held by process {}",
                            Self::PATIENCE.as_secs() / 60,
                            path.display(),
                            if holder.is_empty() {
                                "(unknown)"
                            } else {
                                holder
                            }
                        );
                    }
                    if !said {
                        said = true;
                        eprintln!(
                            "selftest: another run's window self-tests are going (process {}): \
                             waiting for its turn",
                            if holder.is_empty() { "unknown" } else { holder }
                        );
                    }
                    std::thread::sleep(std::time::Duration::from_secs(2));
                }
                Err(std::fs::TryLockError::Error(e)) => panic!("the turn cannot be taken: {e}"),
            }
        }
        let _ = file.set_len(0);
        let _ = (&file).write_all(std::process::id().to_string().as_bytes());
        wake_display();
        Self(file)
    }
}

impl Drop for GuiTurn {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// What a run of a window self-test shares with the rest of the machine, said at the end of a
/// failure: they use the one clipboard and the one display, and they are timed.
fn crowded_note(log: &str) -> String {
    if log.contains("selftest: note:") {
        "see the 'selftest: note:' lines above: the machine was not quiet, and the failing checks \
         are timed or use the shared clipboard"
            .to_owned()
    } else {
        "the machine looked quiet".to_owned()
    }
}

#[test]
#[ignore = "needs a display"]
fn the_window_passes_its_own_selftest() {
    let _turn = GuiTurn::wait();
    let dir = TestDir::new("selftest");
    let path = dir.join("selftest.kdbx");

    let mut vault = Vault::create(&Credentials::password(PASSWORD), "Selftest").unwrap();
    let root = vault.groups().root.id;
    let work = vault.add_group(root, NewGroup::new("Work")).unwrap();
    let deep = vault.add_group(work, NewGroup::new("Deep")).unwrap();
    for i in 0..60 {
        let group = [root, work, deep][i % 3];
        vault
            .add_entry(
                group,
                NewEntry::new(format!("Mailbox {i}"))
                    .with_user_name(format!("user{i}@example.org"))
                    .with_url(format!("https://mail{i}.example.org"))
                    .with_password("not-shown-anywhere"),
            )
            .unwrap();
    }
    vault.save_as(&path).unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_keedex-desktop"));
    command
        .arg(&path)
        .env("KEEDEX_DESKTOP_SELFTEST", "1")
        .env("KEEDEX_PASSWORD", PASSWORD)
        // The self-test writes the list of recent databases: into a folder of its own.
        .env("KEEDEX_DESKTOP_CONFIG_DIR", dir.join("config"));
    let (status, log) = run_app(&mut command, &dir);
    eprintln!("{log}");
    assert!(
        status.success(),
        "the self-test failed ({}):\n{log}",
        crowded_note(&log)
    );
    assert!(log.contains("selftest: PASSED"), "{log}");
}

/// The window self-test on the demo database: the checks that rely on what is in it (the entry
/// view, reveal, the copy keys, and searching and copying with the keyboard alone: Enter right
/// after the last letter, the top match highlighted, a copy that is dropped when the person moves
/// on).
#[test]
#[ignore = "needs a display; overwrites the system clipboard"]
fn the_window_passes_its_own_selftest_on_the_demo_database() {
    let _turn = GuiTurn::wait();
    let dir = TestDir::new("demo");
    let path = dir.join("demo.kdbx");
    demo_vault::make(path.to_str().unwrap(), PASSWORD).unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_keedex-desktop"));
    command
        .arg(&path)
        .env("KEEDEX_DESKTOP_SELFTEST", "1")
        .env("KEEDEX_DESKTOP_DEMO", "1")
        .env("KEEDEX_PASSWORD", PASSWORD)
        .env("KEEDEX_DESKTOP_CONFIG_DIR", dir.join("config"));
    let (status, log) = run_app(&mut command, &dir);
    eprintln!("{log}");
    assert!(
        status.success(),
        "the self-test failed ({}):\n{log}",
        crowded_note(&log)
    );
    assert!(log.contains("selftest: PASSED"), "{log}");
    assert!(
        log.contains("Enter right after typing copies the top match's password"),
        "the keyboard-only checks did not run:\n{log}"
    );
}

/// The automatic lock in the real window: idle time from the settings file, a key press that
/// postpones it, a form with changes that holds it back, the system's notices, and a lock that
/// cannot save and so leaves the vault (and the other program's file) alone.
#[test]
#[ignore = "needs a display; overwrites the system clipboard"]
fn the_window_locks_by_itself_and_never_loses_or_overwrites_anything() {
    let _turn = GuiTurn::wait();
    let dir = TestDir::new("autolock");
    std::fs::create_dir_all(dir.join("config")).unwrap();
    // The setting is read from the settings file; the self-test then makes it a few seconds.
    std::fs::write(
        dir.join("config").join("settings.txt"),
        "idle_minutes = 7\n",
    )
    .unwrap();
    let path = dir.join("autolock.kdbx");

    let mut vault = Vault::create(&Credentials::password(PASSWORD), "Autolock").unwrap();
    let root = vault.groups().root.id;
    for i in 0..12 {
        vault
            .add_entry(
                root,
                NewEntry::new(format!("Mailbox {i}"))
                    .with_user_name(format!("user{i}@example.org"))
                    .with_password("not-shown-anywhere"),
            )
            .unwrap();
    }
    // One entry with a one-time code: the form of it shows a code (the lock must take that off too).
    vault
        .add_entry(
            root,
            NewEntry::new("Mailbox with a code")
                .with_user_name("coder@example.org")
                .with_password("not-shown-anywhere")
                .with_totp("otpauth://totp/Example:coder?secret=JBSWY3DPEHPK3PXP&issuer=Example"),
        )
        .unwrap();
    vault.save_as(&path).unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_keedex-desktop"));
    command
        .arg(&path)
        .env("KEEDEX_DESKTOP_SELFTEST", "autolock")
        .env("KEEDEX_PASSWORD", PASSWORD)
        .env("KEEDEX_DESKTOP_CONFIG_DIR", dir.join("config"));
    if let Some(snapshots) = std::env::var_os("KEEDEX_DESKTOP_SNAPSHOTS") {
        command.env("KEEDEX_DESKTOP_SNAPSHOTS", snapshots);
    }
    let (status, log) = run_app(&mut command, &dir);
    eprintln!("{log}");
    assert!(
        status.success(),
        "the self-test failed ({}):\n{log}",
        crowded_note(&log)
    );
    assert!(log.contains("selftest: PASSED"), "{log}");

    // What is in the file: the other program's entry is there (merged by the lock, with no copy
    // for it), the entries of the forms that an automatic lock applied, the change that the "Try
    // again" saved at the end, and a draft for every form that could not be applied as it was (the
    // code the vault refused, the user name with a character that cannot be stored, the forms that
    // asked about an entry that another program changed or deleted). What was typed over an entry
    // that another program changed is not in that entry.
    let saved = Vault::open(&path, &Credentials::password(PASSWORD)).unwrap();
    let all = saved.entries(Filter::All);
    let has = |title: &str| all.iter().any(|e| e.title == title);
    assert!(has("External one"));
    assert!(has("Mailbox 1") && has("Mailbox 3 (blocked)"));
    assert!(has("Mailbox 5 (theirs)") && !has("Mailbox 5 (mine)"));
    assert!(has("Mailbox 6 (theirs)") && !has("Mailbox 7"));
    assert!(has("Applied by the lock") && has("Idle with a form"));
    assert!(has("Saved by its own Save") && !has("Lost while blocked"));
    assert!(!has("Mailbox 6 (typed)") && !has("Mailbox 7 (typed)"));
    assert!(!all.iter().any(|e| e.title.contains("(kept)")));
    assert!(!has("Refused one") && !has("Refused twice") && !has("Half typed"));
    for draft in [
        "Refused one (unsaved draft)",
        "Refused twice (unsaved draft)",
        "Mailbox 6 (typed) (unsaved draft)",
        "Mailbox 7 (typed) (unsaved draft)",
        "Draft while blocked (unsaved draft)",
        "Refused by its own Save (unsaved draft)",
    ] {
        assert!(has(draft), "{draft}");
    }
    // The code that was not valid is kept as typed, in a protected field of its own.
    let refused = all
        .iter()
        .find(|e| e.title == "Refused one (unsaved draft)")
        .unwrap();
    assert!(!refused.has_totp);
    assert_eq!(
        saved
            .reveal(
                refused.id,
                &vault::FieldRef::Custom("One-time code (as typed)".into())
            )
            .unwrap()
            .expose(),
        "not a valid code!!"
    );
    // 12, "Mailbox with a code" and "External one", "Applied by the lock", "Idle with a form", the five drafts (the one
    // that a blocked lock made is saved by the "Try again" at the end), "Saved by its own Save"
    // and the draft of "Refused by its own Save", "Lid closed during Save" and "Form without a
    // group list", less "Mailbox 7", and "Typed while the notice panicked" and "Typed while the
    // state was read-only" (applied by the lock that the fallback sent).
    assert_eq!(all.len(), 12 + 1 + 3 + 5 + 2 + 2 - 1 + 2);
    // The copy that the lock kept for a changed master key has the change that could not be saved.
    let copies: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            name.contains(".recovered-") && !name.ends_with(".lock")
        })
        .collect();
    // (One for the idle lock, one for a lock by hand and one for a quit by hand, each followed
    // by a sleep; one for the quit by hand after a held lock in the same session; one for the
    // copy that failed, with the sleep's lock behind it; one for the quit whose question a sleep's
    // lock dismissed.)
    assert_eq!(copies.len(), 6, "{copies:?}");
    let has = |title: &str| {
        copies.iter().any(|path| {
            Vault::open(path, &Credentials::password(PASSWORD))
                .unwrap()
                .entries(Filter::All)
                .iter()
                .any(|e| e.title == title)
        })
    };
    assert!(has("Mailbox 1 (kept)"));
    assert!(has("Mailbox 2 (lid)"));
}

/// The lock fires while the main screen's password generator is open: a sleep and the idle time
/// close it, and what was copied from it is taken off the clipboard.
#[test]
#[ignore = "needs a display; overwrites the system clipboard"]
fn the_lock_closes_the_main_screens_generator() {
    let _turn = GuiTurn::wait();
    let dir = TestDir::new("generator-lock");
    let path = dir.join("generator-lock.kdbx");
    let mut vault = Vault::create(&Credentials::password(PASSWORD), "Generator").unwrap();
    let root = vault.groups().root.id;
    vault
        .add_entry(root, NewEntry::new("Mailbox").with_password("x"))
        .unwrap();
    vault.save_as(&path).unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_keedex-desktop"));
    command
        .arg(&path)
        .env("KEEDEX_DESKTOP_SELFTEST", "generator-lock")
        .env("KEEDEX_PASSWORD", PASSWORD)
        .env("KEEDEX_DESKTOP_CONFIG_DIR", dir.join("config"));
    let (status, log) = run_app(&mut command, &dir);
    eprintln!("{log}");
    assert!(
        status.success(),
        "the self-test failed ({}):\n{log}",
        crowded_note(&log)
    );
    assert!(log.contains("selftest: PASSED"), "{log}");
}

/// The main screen's menu button, where there is no menu bar: its rows, the file dialogs that they
/// and their keys bring up (nothing is chosen in them), and the focus afterwards.
#[test]
#[ignore = "needs a display"]
#[cfg(windows)]
fn the_menu_button_opens_the_file_dialogs_and_the_password_dialog() {
    let _turn = GuiTurn::wait();
    let dir = TestDir::new("window-menu");
    let path = dir.join("window-menu.kdbx");
    let mut vault = Vault::create(&Credentials::password(PASSWORD), "Menu").unwrap();
    let root = vault.groups().root.id;
    vault
        .add_entry(root, NewEntry::new("Mailbox").with_password("x"))
        .unwrap();
    vault.save_as(&path).unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_keedex-desktop"));
    command
        .arg(&path)
        .env("KEEDEX_DESKTOP_SELFTEST", "window-menu")
        .env("KEEDEX_PASSWORD", PASSWORD)
        .env("KEEDEX_DESKTOP_CONFIG_DIR", dir.join("config"));
    if let Some(snapshots) = std::env::var_os("KEEDEX_DESKTOP_SNAPSHOTS") {
        command.env("KEEDEX_DESKTOP_SNAPSHOTS", snapshots);
    }
    let (status, log) = run_app(&mut command, &dir);
    eprintln!("{log}");
    assert!(
        status.success(),
        "the self-test failed ({}):\n{log}",
        crowded_note(&log)
    );
    assert!(log.contains("selftest: PASSED"), "{log}");
}

/// The settings sheet in the real window: the keyboard, a choice that is applied and written to
/// the settings file, the moments it does not open, the lock that closes it, and a file that
/// cannot be written.
#[test]
#[ignore = "needs a display"]
fn the_settings_sheet_changes_the_idle_time_and_writes_the_file() {
    let _turn = GuiTurn::wait();
    let dir = TestDir::new("settings");
    std::fs::create_dir_all(dir.join("config")).unwrap();
    // A time that is none of the choices: shown as "Custom (20 minutes)".
    std::fs::write(
        dir.join("config").join("settings.txt"),
        "# mine\nidle_minutes = 20\n",
    )
    .unwrap();
    let path = dir.join("settings.kdbx");
    let mut vault = Vault::create(&Credentials::password(PASSWORD), "Settings").unwrap();
    let root = vault.groups().root.id;
    for i in 0..5 {
        vault
            .add_entry(
                root,
                NewEntry::new(format!("Mailbox {i}")).with_password("x"),
            )
            .unwrap();
    }
    vault.save_as(&path).unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_keedex-desktop"));
    command
        .arg(&path)
        .env("KEEDEX_DESKTOP_SELFTEST", "settings")
        .env("KEEDEX_PASSWORD", PASSWORD)
        .env("KEEDEX_DESKTOP_CONFIG_DIR", dir.join("config"));
    if let Some(snapshots) = std::env::var_os("KEEDEX_DESKTOP_SNAPSHOTS") {
        command.env("KEEDEX_DESKTOP_SNAPSHOTS", snapshots);
    }
    let (status, log) = run_app(&mut command, &dir);
    eprintln!("{log}");
    assert!(
        status.success(),
        "the self-test failed ({}):\n{log}",
        crowded_note(&log)
    );
    assert!(log.contains("selftest: PASSED"), "{log}");
    let file = dir.join("config").join("settings.txt");
    // (the scenario left a folder there to make a write fail, and removed it again)
    assert!(
        !file.is_dir(),
        "the folder that blocked the file was removed"
    );
}

/// The main window at its minimum size, and the group select of the form worked with the keys on a
/// database with many groups, two of them with the same name, and a long note: the open list takes
/// the keys, keeps the highlighted row in view, and chooses; the notes box grows to its limit and
/// scrolls with the wheel.
#[test]
#[ignore = "needs a display"]
fn the_window_at_its_minimum_size_with_many_groups_and_a_long_note() {
    let dir = std::env::temp_dir().join(format!("keedex-desktop-minsize-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("minsize.kdbx");

    let mut vault = Vault::create(&Credentials::password(PASSWORD), "Minsize").unwrap();
    let root = vault.groups().root.id;
    let work = vault.add_group(root, NewGroup::new("Work")).unwrap();
    let email = vault.add_group(work, NewGroup::new("Email")).unwrap();
    vault.add_group(email, NewGroup::new("Archive")).unwrap();
    let personal = vault.add_group(root, NewGroup::new("Personal")).unwrap();
    vault.add_group(personal, NewGroup::new("Email")).unwrap();
    for i in 1..=14 {
        vault
            .add_group(root, NewGroup::new(format!("Group {i:02}")))
            .unwrap();
    }
    let notes = (1..=14)
        .map(|i| format!("Note line {i}: rotate the credentials every ninety days"))
        .collect::<Vec<_>>()
        .join("\n");
    vault
        .add_entry(
            email,
            NewEntry::new("Production database")
                .with_user_name("admin")
                .with_password("not-shown-anywhere")
                .with_notes(notes),
        )
        .unwrap();
    vault.save_as(&path).unwrap();

    wake_display();
    let output = Command::new(env!("CARGO_BIN_EXE_keedex-desktop"))
        .arg(&path)
        .env("KEEDEX_DESKTOP_SELFTEST", "minsize")
        .env("KEEDEX_PASSWORD", PASSWORD)
        .env("KEEDEX_DESKTOP_CONFIG_DIR", dir.join("config"))
        .output()
        .expect("the app starts");
    let log = String::from_utf8_lossy(&output.stderr);
    eprintln!("{log}");
    assert!(output.status.success(), "the self-test failed:\n{log}");
    assert!(log.contains("selftest: PASSED"), "{log}");
    assert!(
        log.contains("selftest: notes box is 160 px tall"),
        "the long note should have grown the box to its limit:\n{log}"
    );
    assert!(
        !log.contains("the long list was not looked at"),
        "the group list was too short to scroll:\n{log}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Wake the display for a few seconds (macOS): a window the system does not draw lays out less than
/// the checks look at. The self-test says so itself when no frame is drawn.
fn wake_display() {
    #[cfg(target_os = "macos")]
    if Command::new("caffeinate")
        .args(["-u", "-t", "5"])
        .spawn()
        .is_ok()
    {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

const KEEPASSXC_CLI: &str = "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli";

/// Run the editing scenario in the real window, then open the file it left with a fresh vault and
/// with KeePassXC: what the window saved is what is there, in every field.
#[test]
#[ignore = "needs a display"]
fn the_window_edits_and_saves_and_the_file_is_what_the_form_said() {
    let _turn = GuiTurn::wait();
    use std::io::Write;
    use std::process::Stdio;

    let dir = TestDir::new("edit");
    let path = dir.join("edit.kdbx");

    let mut vault = Vault::create(&Credentials::password(PASSWORD), "Edit").unwrap();
    let root = vault.groups().root.id;
    let work = vault.add_group(root, NewGroup::new("Work")).unwrap();
    let deep = vault.add_group(work, NewGroup::new("Deep")).unwrap();
    for i in 0..60 {
        let group = [root, work, deep][i % 3];
        vault
            .add_entry(
                group,
                NewEntry::new(format!("Mailbox {i}"))
                    .with_user_name(format!("user{i}@example.org"))
                    .with_password("not-shown-anywhere"),
            )
            .unwrap();
    }
    vault.save_as(&path).unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_keedex-desktop"));
    command
        .arg(&path)
        .env("KEEDEX_DESKTOP_SELFTEST", "edit")
        .env("KEEDEX_PASSWORD", PASSWORD)
        .env("KEEDEX_DESKTOP_CONFIG_DIR", dir.join("config"));
    let (status, log) = run_app(&mut command, &dir);
    eprintln!("{log}");
    assert!(
        status.success(),
        "the self-test failed ({}):\n{log}",
        crowded_note(&log)
    );
    assert!(log.contains("selftest: PASSED"), "{log}");

    // ---- the file, read by a fresh vault
    let saved = Vault::open(&path, &Credentials::password(PASSWORD)).unwrap();
    let all = saved.entries(Filter::All);
    let by_title = |title: &str| all.iter().find(|e| e.title == title);
    let router = by_title("Router login 2").expect("the new entry was saved, and renamed");
    assert!(by_title("Router login").is_none());
    assert_eq!(router.group, work);
    assert_eq!(router.tags, ["network"], "'home' was taken off");
    assert!(router.has_totp, "the code was kept");
    let view = saved.entry(router.id).unwrap();
    use vault::FieldRef;
    let reveal = |field: FieldRef| saved.reveal(router.id, &field).unwrap().expose().to_owned();
    assert_eq!(reveal(FieldRef::UserName), "admin");
    assert_eq!(reveal(FieldRef::Url), "https://router.local/admin");
    assert_eq!(reveal(FieldRef::Notes), "only line");
    assert_eq!(reveal(FieldRef::Password), "typed-by-the-selftest-1");
    assert_eq!(reveal(FieldRef::Custom("Serial".into())), "SN-001");
    let serial = view.fields.iter().find(|f| f.name == "Serial").unwrap();
    assert!(serial.protected, "the protected flag was saved");
    assert!(view.fields.iter().all(|f| f.name != "Spare"));
    assert_eq!(
        saved.attachment(router.id, "attach.txt").unwrap().expose(),
        b"attached by the self-test"
    );
    assert!(
        !view.history.is_empty(),
        "the edit of an existing entry kept the earlier version"
    );
    // The other changes of the scenario.
    assert!(
        by_title("Mailbox 1 (edited)").is_some() && by_title("External one").is_some(),
        "the save merged the other program's file and kept this version"
    );
    // The steps that need a folder that cannot be written say whether they could run (not as root).
    if log.contains("selftest: read-only steps ran") {
        assert!(by_title("Mailbox 3 (unsaved)").is_some(), "retry saved it");
        assert!(
            by_title("Mailbox 4 (kept)").is_some(),
            "lock saved it when the folder worked"
        );
    } else {
        assert!(
            log.contains("selftest: read-only steps skipped"),
            "the scenario said nothing about the read-only steps:\n{log}"
        );
        assert!(
            by_title("Mailbox 3 (unsaved)").is_none() && by_title("Mailbox 4 (kept)").is_none()
        );
    }
    // Changed here and in another program: the newer is the entry, the other is in its history.
    let mine = by_title("Mailbox 2 (mine)").expect("the newer version of the conflict");
    assert!(by_title("Mailbox 2").is_none() && by_title("Mailbox 2 (theirs)").is_none());
    assert!(
        saved
            .entry(mine.id)
            .unwrap()
            .history
            .iter()
            .any(|h| h.title == "Mailbox 2 (theirs)"),
        "the version that lost is in the history"
    );
    // Changed or deleted by another program while nothing was unsaved: merged without a question.
    assert!(by_title("Mailbox 7 (elsewhere)").is_some() && by_title("Mailbox 8").is_none());
    // An entry that was deleted elsewhere while its form said it had changed is gone, and what
    // was typed for it was not written.
    assert!(!all.iter().any(|e| e.title.starts_with("Mailbox 14")));
    // The master key was changed and put back: nothing of this side was lost.
    assert!(by_title("Mailbox 9 (kept)").is_some() && by_title("Mailbox 10 (after)").is_some());
    assert!(
        !all.iter().any(|e| e.title.starts_with("A very long")),
        "deleted for good"
    );
    // What was typed with real keys, field by field.
    let typed = by_title("Typed entry").expect("the typed entry was saved");
    let tview = saved.entry(typed.id).unwrap();
    let treveal = |field: FieldRef| saved.reveal(typed.id, &field).unwrap().expose().to_owned();
    assert_eq!(treveal(FieldRef::UserName), "typed-user");
    assert_eq!(treveal(FieldRef::Password), "typed-secret-2");
    assert!(typed.has_totp, "the one-time code that was typed");
    assert!(
        typed.tags.iter().any(|t| t == "typed-tag")
            && typed.tags.iter().any(|t| t == "unconfirmed"),
        "the tag confirmed with Return and the one that was not: {:?}",
        typed.tags
    );
    assert_eq!(treveal(FieldRef::Custom("Kind".into())), "plain-value");
    assert_eq!(
        treveal(FieldRef::Custom("Token".into())),
        "tok-456",
        "typed over the protected value"
    );
    let kind = tview.fields.iter().find(|f| f.name == "Kind").unwrap();
    let token = tview.fields.iter().find(|f| f.name == "Token").unwrap();
    assert!(!kind.protected && token.protected);
    assert_eq!(
        all.len(),
        60 + 2 + 1 - 1 - 1,
        "the 60, the two new entries, the external one, and two that were deleted elsewhere"
    );
    if let Some(bin) = saved.recycle_bin() {
        assert!(
            saved.entries(Filter::InGroupDeep(bin)).is_empty(),
            "the bin was emptied"
        );
    }

    // ---- and by KeePassXC
    if std::path::Path::new(KEEPASSXC_CLI).exists() {
        let cli = |command: &[&str], rest: &[&str]| {
            let mut child = Command::new(KEEPASSXC_CLI)
                .args(command)
                .arg(&path)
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
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let shown = cli(
            &["show", "-s", "--all", "--show-attachments"],
            &["Work/Router login 2"],
        );
        for expected in [
            "admin",
            "typed-by-the-selftest-1",
            "only line",
            "Serial",
            "SN-001",
            "attach.txt",
            "https://router.local/admin",
        ] {
            assert!(shown.contains(expected), "{expected:?} missing:\n{shown}");
        }
        assert!(cli(&["ls", "-R", "-f"], &[]).contains("Work/Router login 2"));
    } else {
        assert!(
            std::env::var("KEEDEX_REQUIRE_KEEPASSXC").as_deref() != Ok("1"),
            "KEEDEX_REQUIRE_KEEPASSXC=1, but {KEEPASSXC_CLI} is not installed"
        );
    }
}

/// The types on the macOS general pasteboard, and whether it holds a string: asked through a
/// script, and never the text itself.
#[cfg(target_os = "macos")]
fn pasteboard_has_text() -> bool {
    let out = Command::new("osascript")
        .args(["-l", "JavaScript", "-e"])
        .arg(
            "ObjC.import('AppKit'); \
             const s = $.NSPasteboard.generalPasteboard.stringForType('public.utf8-plain-text'); \
             s.isNil() ? 'none' : 'text'",
        )
        .output()
        .expect("osascript runs");
    String::from_utf8_lossy(&out.stdout).trim() == "text"
}

/// A quit signal runs the same shutdown as closing the window: the copied password is taken off
/// the pasteboard and the process ends at once (not 30 s later, nor never).
#[cfg(target_os = "macos")]
#[test]
#[ignore = "needs a display; overwrites the system clipboard"]
fn a_quit_signal_takes_the_copied_password_off_the_clipboard() {
    let _turn = GuiTurn::wait();
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let dir = TestDir::new("signal");
    let path = dir.join("signal.kdbx");
    let mut vault = Vault::create(&Credentials::password(PASSWORD), "Signal").unwrap();
    let root = vault.groups().root.id;
    vault
        .add_entry(
            root,
            NewEntry::new("One").with_password("not-shown-anywhere"),
        )
        .unwrap();
    vault.save_as(&path).unwrap();

    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_keedex-desktop"))
            .arg(&path)
            .env("KEEDEX_DESKTOP_SELFTEST", "copy-hold")
            .env("KEEDEX_PASSWORD", PASSWORD)
            .env("KEEDEX_DESKTOP_CONFIG_DIR", dir.join("config"))
            .stderr(Stdio::piped())
            .spawn()
            .expect("the app starts");
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let copied = lines
            .by_ref()
            .map_while(Result::ok)
            .any(|line| line.contains("selftest: COPIED"));
        assert!(copied, "the app never copied");
        assert!(pasteboard_has_text(), "the copy is on the pasteboard");

        let sent = Instant::now();
        // SAFETY: a signal to the child process this test started.
        assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if sent.elapsed() > Duration::from_secs(10) {
                let _ = child.kill();
                panic!("the app did not end after signal {signal}");
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(status.code(), Some(128 + signal), "signal {signal}");
        assert!(
            !pasteboard_has_text(),
            "signal {signal} left the password on the pasteboard"
        );
    }
}

/// The menu bar (macOS): the native menus read item by item on every screen, and driven by clicks
/// and typed shortcuts; Edit in the master password fields (no copy, no cut); what each item does
/// is what the window's own control does. `KEEDEX_DESKTOP_MENU_DUMP=<file>` keeps the menus of
/// every state as text.
#[test]
#[ignore = "needs a display; overwrites the system clipboard"]
#[cfg(target_os = "macos")]
fn the_menu_bar_does_what_the_windows_own_controls_do() {
    let _turn = GuiTurn::wait();
    let dir = TestDir::new("menu");
    let path = dir.join("menu.kdbx");

    let mut vault = Vault::create(&Credentials::password(PASSWORD), "Menu").unwrap();
    let root = vault.groups().root.id;
    for i in 0..8 {
        vault
            .add_entry(
                root,
                NewEntry::new(format!("Mailbox {i}"))
                    .with_user_name(format!("user{i}@example.org"))
                    .with_password(format!("pw-{i}")),
            )
            .unwrap();
    }
    vault.save_as(&path).unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_keedex-desktop"));
    command
        .arg(&path)
        .env("KEEDEX_DESKTOP_SELFTEST", "menu")
        .env("KEEDEX_PASSWORD", PASSWORD)
        .env("KEEDEX_DESKTOP_CONFIG_DIR", dir.join("config"));
    if let Some(dump) = std::env::var_os("KEEDEX_DESKTOP_MENU_DUMP") {
        command.env("KEEDEX_DESKTOP_MENU_DUMP", dump);
    }
    if let Some(snapshots) = std::env::var_os("KEEDEX_DESKTOP_SNAPSHOTS") {
        command.env("KEEDEX_DESKTOP_SNAPSHOTS", snapshots);
    }
    let (status, log) = run_app(&mut command, &dir);
    eprintln!("{log}");
    assert!(
        status.success(),
        "the self-test failed ({}):\n{log}",
        crowded_note(&log)
    );
    assert!(log.contains("selftest: PASSED"), "{log}");
}

/// The "Change master password" dialog in the real window: the keys, the fields that neither copy
/// nor cut, the refusals, a change, and a lock with the dialog filled in. The file that is left
/// opens with the new password and not with the old one.
#[test]
#[ignore = "needs a display; overwrites the system clipboard"]
#[cfg(any(target_os = "macos", windows))]
fn the_window_changes_the_master_password() {
    let _turn = GuiTurn::wait();
    let dir = TestDir::new("password-change");
    let path = dir.join("password-change.kdbx");
    let mut vault = Vault::create(&Credentials::password(PASSWORD), "Password").unwrap();
    let root = vault.groups().root.id;
    for i in 0..3 {
        vault
            .add_entry(
                root,
                NewEntry::new(format!("Mailbox {i}")).with_password("x"),
            )
            .unwrap();
    }
    vault.save_as(&path).unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_keedex-desktop"));
    command
        .arg(&path)
        .env("KEEDEX_DESKTOP_SELFTEST", "password-change")
        .env("KEEDEX_PASSWORD", PASSWORD)
        .env("KEEDEX_DESKTOP_CONFIG_DIR", dir.join("config"));
    if let Some(snapshots) = std::env::var_os("KEEDEX_DESKTOP_SNAPSHOTS") {
        command.env("KEEDEX_DESKTOP_SNAPSHOTS", snapshots);
    }
    let (status, log) = run_app(&mut command, &dir);
    eprintln!("{log}");
    assert!(
        status.success(),
        "the self-test failed ({}):\n{log}",
        crowded_note(&log)
    );
    assert!(log.contains("selftest: PASSED"), "{log}");

    // The new password of the scenario (`selftest/passwordview.rs`, `STRONG`).
    let new = Credentials::password("Vq7#mPz2!Lw9&Kd4xRb");
    let saved = Vault::open(&path, &new).expect("the new password opens the file");
    assert_eq!(saved.entries(Filter::All).len(), 3);
    assert!(
        Vault::open(&path, &Credentials::password(PASSWORD)).is_err(),
        "the old password still opens the file"
    );
}

/// What was merged last: group editing in the sidebar, Undo of a delete, the notice in the middle
/// of the window, Save and Save As of the File menu, and the focus around the password generator.
#[test]
#[ignore = "needs a display"]
fn the_window_does_group_editing_undo_the_file_menu_and_the_notice() {
    let _turn = GuiTurn::wait();
    let dir = TestDir::new("recent");
    let path = dir.join("recent.kdbx");

    let mut vault = Vault::create(&Credentials::password(PASSWORD), "Recent").unwrap();
    let root = vault.groups().root.id;
    let alpha = vault.add_group(root, NewGroup::new("Alpha")).unwrap();
    let beta = vault.add_group(root, NewGroup::new("Beta")).unwrap();
    for (group, title) in [
        (alpha, "Alpha one"),
        (alpha, "Alpha two"),
        (beta, "Beta one"),
    ] {
        vault
            .add_entry(
                group,
                NewEntry::new(title).with_password("not-shown-anywhere"),
            )
            .unwrap();
    }
    vault.save_as(&path).unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_keedex-desktop"));
    command
        .arg(&path)
        .env("KEEDEX_DESKTOP_SELFTEST", "recent")
        .env("KEEDEX_PASSWORD", PASSWORD)
        // The notices with Undo stay while the self-test looks at them.
        .env("KEEDEX_DESKTOP_TOAST_SECS", "60")
        .env("KEEDEX_DESKTOP_CONFIG_DIR", dir.join("config"));
    let (status, log) = run_app(&mut command, &dir);
    eprintln!("{log}");
    assert!(
        status.success(),
        "the self-test failed ({}):\n{log}",
        crowded_note(&log)
    );
    assert!(log.contains("selftest: PASSED"), "{log}");

    // The files that are left: the one that was opened, and the one of Save As.
    for (file, user) in [
        ("recent.kdbx", "saved-by-cmd-s"),
        ("copy.kdbx", "after-save-as"),
    ] {
        let saved = Vault::open(dir.join(file), &Credentials::password(PASSWORD)).unwrap();
        let tree = saved.groups();
        let names = |node: &vault::GroupNode| {
            let mut names: Vec<String> = node
                .children
                .iter()
                .filter(|c| !c.is_recycle_bin)
                .map(|c| c.name.clone())
                .collect();
            names.sort();
            names
        };
        let child = |node: &vault::GroupNode, name: &str| {
            node.children
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("{file}: no group {name}"))
                .clone()
        };
        let titles = |group: vault::GroupId| {
            let mut titles: Vec<String> = saved
                .entries(Filter::InGroup(group))
                .into_iter()
                .map(|e| e.title)
                .collect();
            titles.sort();
            titles
        };
        assert_eq!(names(&tree.root), ["Alpha", "Gamma"], "{file}: the top");
        let alpha = child(&tree.root, "Alpha");
        let gamma = child(&tree.root, "Gamma");
        assert_eq!(names(&alpha), ["Beta"], "{file}: in Alpha");
        assert_eq!(names(&gamma), ["Epsilon"], "{file}: in Gamma");
        assert_eq!(titles(alpha.id), ["Alpha two"], "{file}: entries of Alpha");
        let beta = child(&alpha, "Beta");
        assert_eq!(titles(beta.id), ["Beta one"], "{file}: entries of Beta");
        if let Some(bin) = saved.recycle_bin() {
            assert!(
                saved.entries(Filter::InGroupDeep(bin)).is_empty(),
                "{file}: the bin is empty"
            );
        }
        let one = saved.entries(Filter::InGroup(beta.id)).remove(0);
        assert_eq!(one.username, user, "{file}: the user name of Beta one");
    }
}
