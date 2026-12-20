//! The built binary, run on a throwaway sample database. The password reaches it the way
//! scripts give it: the `KEEDEX_PASSWORD` environment variable. No network is involved.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const ENTRY: &str = "Accounts/TOTP and custom fields";

fn sample() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../samples/keepassxc/xml-rich.kdbx")
}

fn keedex(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_keedex"));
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
    assert!(out.lines().all(|l| l.split('\t').count() == 3));
}

#[test]
fn show_prints_the_fields_and_no_secret() {
    let output = on_sample("show", &[ENTRY]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let out = text(&output.stdout);
    assert!(out.contains("Title:      TOTP and custom fields"), "{out}");
    assert!(out.contains("User name:  tester"));
    assert!(
        out.contains("Account ID: ACC-0042") || out.contains("Account ID:"),
        "{out}"
    );
    assert!(out.contains("ACC-0042"));
    assert!(out.contains("Password:   ********"));
    assert!(out.contains("TOTP:       yes"));
    assert!(out.contains("History:    2 versions"));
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
    for command in ["show", "totp", "generate"] {
        assert_eq!(run(&[command, "--help"]).status.code(), Some(0));
    }
}
