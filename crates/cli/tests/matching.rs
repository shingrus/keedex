//! The `match` command of the built binary, on a throwaway database that the binary itself
//! fills with `add`. No network is involved.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use vault::{Credentials, Vault};

const PASSWORD: &str = "keedex-test";
const ENTRY_PASSWORD: &str = "entry-secret-9137";

/// A scratch directory under the system temp dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("keedex-match-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    /// A database with four entries made by `keedex add`.
    fn database(&self) -> PathBuf {
        let path = self.0.join("db.kdbx");
        Vault::create(&Credentials::password(PASSWORD), "Test")
            .unwrap()
            .save_as(&path)
            .unwrap();
        for (title, user, url) in [
            ("Alpha", "gist-user", "https://gist.github.com"),
            ("Zulu", "main-user", "https://github.com/login"),
            ("Tab\there", "odd", "github.com"),
            ("Other", "other", "https://example.com"),
        ] {
            let output = keedex(&[
                "add",
                text_of(&path),
                title,
                "--username",
                user,
                "--url",
                url,
            ])
            .env("KEEDEX_ENTRY_PASSWORD", ENTRY_PASSWORD)
            .output()
            .unwrap();
            assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        }
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const SUITE: &str = "matching";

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
        .env_remove("KEEDEX_ENTRY_PASSWORD")
        .env_remove("KEEDEX_ENTRY_TOTP")
        .env("KEEDEX_PASSWORD", PASSWORD)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn text_of(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn matches(database: &Path, url: &str) -> Output {
    let output = keedex(&["match", text_of(database), url]).output().unwrap();
    for stream in [&output.stdout, &output.stderr] {
        assert!(!text(stream).contains(ENTRY_PASSWORD), "password printed");
    }
    output
}

#[test]
fn match_lists_exact_before_same_site_and_saves_nothing() {
    let scratch = Scratch::new("order");
    let database = scratch.database();
    let before = std::fs::read(&database).unwrap();

    let output = matches(&database, "https://github.com/session");
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let out = text(&output.stdout);
    let lines: Vec<Vec<&str>> = out.lines().map(|l| l.split('\t').collect()).collect();
    let columns: Vec<&[&str]> = lines.iter().map(|l| &l[..3]).collect();
    assert_eq!(
        columns,
        [
            ["Tab\\there", "odd", "exact"],
            ["Zulu", "main-user", "exact"],
            ["Alpha", "gist-user", "site"],
        ],
        "{out}"
    );
    assert!(lines.iter().all(|l| l.len() == 4 && l[3].len() == 36));

    // The ID is one `show` takes.
    let shown = keedex(&[
        "show",
        text_of(&database),
        lines[1][3],
        "--reveal",
        "username",
    ])
    .output()
    .unwrap();
    assert_eq!(text(&shown.stdout), "main-user\n");
    assert_eq!(std::fs::read(&database).unwrap(), before);
}

#[test]
fn no_match_prints_nothing_and_succeeds() {
    let scratch = Scratch::new("none");
    let database = scratch.database();
    for url in [
        "https://github.com.evil.io/",
        "https://github.com@evil.io/",
        "https://gıthub.com/",
        "http://github.com/",
        "file:///x",
        "about:blank",
        "",
        "not an address",
    ] {
        let output = matches(&database, url);
        assert_eq!(output.status.code(), Some(0), "{url}");
        assert_eq!(text(&output.stdout), "", "{url}");
        assert_eq!(text(&output.stderr), "", "{url}");
    }
}

#[test]
fn a_wrong_password_exits_as_for_other_commands() {
    let scratch = Scratch::new("wrong");
    let database = scratch.database();
    let output = keedex(&["match", text_of(&database), "https://github.com/"])
        .env("KEEDEX_PASSWORD", "not-it")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(text(&output.stdout), "");
    assert!(!text(&output.stderr).contains(ENTRY_PASSWORD));
}
