//! Runs the real window through its own self-test (see `src/selftest.rs`). It needs a display
//! and a logged-in desktop session, so it is ignored by default:
//!
//! `cargo test -p keedex-desktop --test selftest -- --ignored --nocapture`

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
