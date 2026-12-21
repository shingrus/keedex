//! Runs the real window through its own self-test (see `src/selftest.rs`). It needs a display
//! and a logged-in desktop session, so it is ignored by default, and the self-test is a cargo
//! feature that a normal build does not have:
//!
//! `cargo test -p keedex-desktop --features selftest --test selftest -- --ignored --nocapture`
//!
//! Both tests overwrite the system clipboard (they copy a password).
#![cfg(feature = "selftest")]

use std::process::Command;

use vault::{Credentials, NewEntry, NewGroup, Vault};

const PASSWORD: &str = "selftest-password";

#[test]
#[ignore = "needs a display"]
fn the_window_passes_its_own_selftest() {
    let dir = std::env::temp_dir().join(format!("keedex-desktop-selftest-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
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

    let output = Command::new(env!("CARGO_BIN_EXE_keedex-desktop"))
        .arg(&path)
        .env("KEEDEX_DESKTOP_SELFTEST", "1")
        .env("KEEDEX_PASSWORD", PASSWORD)
        // The self-test writes the list of recent databases: into a folder of its own.
        .env("KEEDEX_DESKTOP_CONFIG_DIR", dir.join("config"))
        .output()
        .expect("the app starts");
    let log = String::from_utf8_lossy(&output.stderr);
    eprintln!("{log}");
    assert!(output.status.success(), "the self-test failed:\n{log}");
    assert!(log.contains("selftest: PASSED"), "{log}");
    let _ = std::fs::remove_dir_all(&dir);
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
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let dir = std::env::temp_dir().join(format!("keedex-desktop-signal-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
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
    let _ = std::fs::remove_dir_all(&dir);
}
