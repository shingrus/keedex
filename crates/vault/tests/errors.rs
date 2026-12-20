//! Wrong credentials against damaged files, over every sample in `samples/`.

mod common;

use common::*;
use vault::{Error, Vault};

/// A KDBX 4 sample with the cheap AES key derivation, for the checks that open it many times.
const KDBX4: &str = "keepass2/keepassrs-kdbx41-aes";

fn kdbx3_samples() -> Vec<std::path::PathBuf> {
    let found: Vec<_> = all_samples()
        .into_iter()
        .filter(|p| is_kdbx3(&std::fs::read(p).unwrap()))
        .collect();
    assert!(found.len() >= 3, "expected several KDBX 3 samples");
    found
}

fn check_invalid(label: &str, bytes: &[u8], path: &std::path::Path) {
    match Vault::from_bytes(bytes, &credentials(path)) {
        Err(Error::InvalidFile(_)) => {}
        other => panic!(
            "{} ({label}): expected InvalidFile, got {other:?}",
            path.display()
        ),
    }
}

fn truncations(path: &std::path::Path) {
    let bytes = std::fs::read(path).unwrap();
    let n = bytes.len();
    for (label, len) in [
        ("n-1", n - 1),
        ("n-16", n - 16),
        ("n-17", n - 17),
        ("n-100", n - 100),
        ("n/2", n / 2),
    ] {
        check_invalid(label, &bytes[..len], path);
    }
}

#[test]
fn truncated_kdbx3_files_are_damaged_not_locked() {
    for path in kdbx3_samples() {
        truncations(&path);
    }
}

#[test]
fn damaged_end_of_kdbx3_files_is_damaged_not_locked() {
    for path in kdbx3_samples() {
        let bytes = std::fs::read(&path).unwrap();
        let n = bytes.len();
        // Every byte of the last cipher block, flipped one at a time.
        for i in n - 16..n {
            let mut damaged = bytes.clone();
            damaged[i] ^= 0x01;
            check_invalid(&format!("byte {i} flipped"), &damaged, &path);
        }
    }
}

#[test]
fn damaged_kdbx4_file_is_damaged_not_locked() {
    let path = samples().join(format!("{KDBX4}.kdbx"));
    assert!(!is_kdbx3(&std::fs::read(&path).unwrap()));
    truncations(&path);

    let bytes = std::fs::read(&path).unwrap();
    let n = bytes.len();
    for i in [n - 16, n - 9, n - 1] {
        let mut damaged = bytes.clone();
        damaged[i] ^= 0x01;
        check_invalid(&format!("byte {i} flipped"), &damaged, &path);
    }
}

#[test]
fn wrong_password_is_wrong_credentials_on_every_sample() {
    let samples = all_samples();
    assert!(!samples.is_empty());
    for path in samples {
        let bytes = std::fs::read(&path).unwrap();
        // Every sample here has a password (see `samples/README.md`); the key file, when it
        // has one, stays right so that only the password is wrong.
        assert!(
            !path.with_extension("nopassword").exists(),
            "{}",
            path.display()
        );
        let wrong: &[&str] = if is_kdbx3(&bytes) {
            &[
                "not-the-password",
                "",
                "keedex-tesu",
                "KEEDEX-TEST",
                "x",
                "keedex-test ",
            ]
        } else {
            &["not-the-password", "keedex-tesu"]
        };
        for password in wrong {
            let credentials = credentials_with_password(&path, password);
            match Vault::from_bytes(&bytes, &credentials) {
                Err(Error::WrongCredentials) => {}
                other => panic!(
                    "{} with password {password:?}: expected WrongCredentials, got {other:?}",
                    path.display()
                ),
            }
        }
    }
}
