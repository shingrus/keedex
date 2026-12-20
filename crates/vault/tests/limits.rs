//! What a file may ask for when it is opened: key-derivation cost, decompressed size, nesting.
//!
//! The crafted files are made from real samples by rewriting the key-derivation parameters in the
//! header (for KDBX 4 the unkeyed header SHA-256 is recomputed, so the file gets as far as the
//! key derivation), the same way as the tests of the `keepass` fork do. What they ask for is far
//! too expensive to run, so a test that opens one passes only because the vault refuses it
//! *before* it derives anything, and every such opening is timed.

mod common;

use std::time::{Duration, Instant};

use common::*;
use sha2::{Digest, Sha256};
use vault::{Credentials, Error, KdfLimit, KdfRequest, OpenOptions, Vault, kdf_request};

/// How long an opening that is refused may take: it reads a few KiB and compares numbers.
const REFUSED_WITHIN: Duration = Duration::from_secs(2);

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

/// KDBX 4, Argon2d, 1 MiB, 2 passes, 2 lanes.
const ARGON2: &str = "keepass2/gokeepasslib-kdbx41";
/// KDBX 4, AES-KDF, 100 rounds.
const AES4: &str = "keepass2/keepassrs-kdbx41-aes";
/// KDBX 3.1, AES-KDF, 6000 rounds.
const AES3: &str = "keepass2/keepassxc-newdatabase-kdbx31";

const ARGON2ID_UUID: [u8; 16] = [
    0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6,
];

fn path(name: &str) -> std::path::PathBuf {
    samples().join(format!("{name}.kdbx"))
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(path(name)).unwrap()
}

fn right(name: &str) -> Credentials {
    credentials(&path(name))
}

fn wrong(name: &str) -> Credentials {
    credentials_with_password(&path(name), "not-the-password")
}

// ---------------------------------------------------------------------------------------------
// Making the files
// ---------------------------------------------------------------------------------------------

type VariantDictionary = Vec<(u8, Vec<u8>, Vec<u8>)>;

/// The entries of a variant dictionary: `(type, key, value)`.
fn read_variant_dictionary(vd: &[u8]) -> VariantDictionary {
    let mut out = Vec::new();
    let mut pos = 2; // the version
    while vd[pos] != 0 {
        let value_type = vd[pos];
        let key_len = u32::from_le_bytes(vd[pos + 1..pos + 5].try_into().unwrap()) as usize;
        let key = vd[pos + 5..pos + 5 + key_len].to_vec();
        let pos2 = pos + 5 + key_len;
        let value_len = u32::from_le_bytes(vd[pos2..pos2 + 4].try_into().unwrap()) as usize;
        let value = vd[pos2 + 4..pos2 + 4 + value_len].to_vec();
        out.push((value_type, key, value));
        pos = pos2 + 4 + value_len;
    }
    out
}

fn write_variant_dictionary(entries: &VariantDictionary) -> Vec<u8> {
    let mut out = vec![0, 1]; // version 1.0
    for (value_type, key, value) in entries {
        out.push(*value_type);
        out.extend_from_slice(&(key.len() as u32).to_le_bytes());
        out.extend_from_slice(key);
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(value);
    }
    out.push(0);
    out
}

/// A KDBX 4 file with numeric KDF parameters changed (`M` memory in bytes, `I` iterations,
/// `P` lanes, `R` AES rounds) and, if `uuid` is given, another KDF algorithm; the hash of the
/// header is made right. The HMAC after it is stale, so the key is wrong whatever it is.
fn kdbx4_with_kdf(name: &str, changes: &[(&str, u64)], uuid: Option<[u8; 16]>) -> Vec<u8> {
    let data = read(name);
    let mut header = data[..12].to_vec();
    let mut pos = 12;
    loop {
        let field_type = data[pos];
        let len = u32::from_le_bytes(data[pos + 1..pos + 5].try_into().unwrap()) as usize;
        let value = &data[pos + 5..pos + 5 + len];
        pos += 5 + len;

        let value = if field_type == 11 {
            let mut entries = read_variant_dictionary(value);
            for (key, new) in changes {
                let entry = entries
                    .iter_mut()
                    .find(|(_, k, _)| k == key.as_bytes())
                    .unwrap_or_else(|| panic!("{name} has no parameter {key}"));
                entry.2 = match entry.2.len() {
                    8 => new.to_le_bytes().to_vec(),
                    4 => u32::try_from(*new).unwrap().to_le_bytes().to_vec(),
                    n => panic!("parameter {key} has {n} bytes"),
                };
            }
            if let Some(uuid) = uuid {
                let entry = entries.iter_mut().find(|(_, k, _)| k == b"$UUID").unwrap();
                entry.2 = uuid.to_vec();
            }
            write_variant_dictionary(&entries)
        } else {
            value.to_vec()
        };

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

/// A KDBX 3 file with other transform rounds.
fn kdbx3_with_rounds(name: &str, rounds: u64) -> Vec<u8> {
    let mut data = read(name);
    let mut pos = 12;
    loop {
        let field_type = data[pos];
        let len = u16::from_le_bytes(data[pos + 1..pos + 3].try_into().unwrap()) as usize;
        if field_type == 6 {
            assert_eq!(len, 8);
            data[pos + 3..pos + 11].copy_from_slice(&rounds.to_le_bytes());
            return data;
        }
        assert_ne!(field_type, 0, "no transform rounds");
        pos += 3 + len;
    }
}

// ---------------------------------------------------------------------------------------------
// Refused before anything is derived
// ---------------------------------------------------------------------------------------------

/// Open `data` by default, with the right credentials and the wrong ones, and require
/// `KdfTooExpensive` with exactly this request and limit, in no time.
fn assert_refused(what: &str, data: &[u8], sample: &str, request: KdfRequest, limit: KdfLimit) {
    assert_eq!(kdf_request(data).unwrap(), request, "{what}: kdf_request");
    for credentials in [right(sample), wrong(sample)] {
        let started = Instant::now();
        let result = Vault::from_bytes(data, &credentials);
        assert!(
            started.elapsed() < REFUSED_WITHIN,
            "{what}: took {:?}",
            started.elapsed()
        );
        match result {
            Err(Error::KdfTooExpensive {
                request: r,
                limit: l,
            }) => {
                assert_eq!(r, request, "{what}");
                assert_eq!(l, limit, "{what}");
            }
            other => panic!("{what}: expected KdfTooExpensive, got {other:?}"),
        }
    }
}

fn argon2d(memory_bytes: u64, iterations: u64, parallelism: u32) -> KdfRequest {
    KdfRequest::Argon2d {
        memory_bytes,
        iterations,
        parallelism,
    }
}

#[test]
fn argon2_memory_over_the_limit_is_refused() {
    for memory in [2 * GIB, 1024 * GIB] {
        let data = kdbx4_with_kdf(ARGON2, &[("M", memory)], None);
        assert_refused(
            "memory",
            &data,
            ARGON2,
            argon2d(memory, 2, 2),
            KdfLimit::Argon2Memory { max_bytes: GIB },
        );
    }
}

#[test]
fn argon2_parallelism_over_the_limit_is_refused() {
    for lanes in [65u32, 1000] {
        let data = kdbx4_with_kdf(ARGON2, &[("P", u64::from(lanes))], None);
        assert_refused(
            "lanes",
            &data,
            ARGON2,
            argon2d(MIB, 2, lanes),
            KdfLimit::Argon2Parallelism { max: 64 },
        );
    }
}

#[test]
fn argon2_work_over_the_limit_is_refused() {
    // 1 GiB is allowed and 64 passes over it are exactly the limit; the 65th pass is over it.
    let data = kdbx4_with_kdf(ARGON2, &[("M", GIB), ("I", 65)], None);
    assert_refused(
        "work",
        &data,
        ARGON2,
        argon2d(GIB, 65, 2),
        KdfLimit::Argon2Work {
            max: 64 * 1024 * 1024,
        },
    );
}

#[test]
fn argon2id_is_told_from_argon2d() {
    let data = kdbx4_with_kdf(ARGON2, &[("M", 2 * GIB)], Some(ARGON2ID_UUID));
    assert_refused(
        "argon2id",
        &data,
        ARGON2,
        KdfRequest::Argon2id {
            memory_bytes: 2 * GIB,
            iterations: 2,
            parallelism: 2,
        },
        KdfLimit::Argon2Memory { max_bytes: GIB },
    );
}

#[test]
fn aes_rounds_over_the_limit_are_refused() {
    for rounds in [500_000_001, u64::MAX] {
        let data = kdbx4_with_kdf(AES4, &[("R", rounds)], None);
        assert_refused(
            "kdbx4 rounds",
            &data,
            AES4,
            KdfRequest::Aes { rounds },
            KdfLimit::AesRounds { max: 500_000_000 },
        );

        let data = kdbx3_with_rounds(AES3, rounds);
        assert_refused(
            "kdbx3 rounds",
            &data,
            AES3,
            KdfRequest::Aes { rounds },
            KdfLimit::AesRounds { max: 500_000_000 },
        );
    }
}

/// Open `data` with `options`, with the right and the wrong credentials: the answer is
/// `UnsupportedKdf` with this request, at once, and its text is clean.
fn assert_unsupported(what: &str, data: &[u8], options: &OpenOptions, request: KdfRequest) {
    for credentials in [right(ARGON2), wrong(ARGON2)] {
        let started = Instant::now();
        let result = Vault::from_bytes_with(data, &credentials, options);
        assert!(started.elapsed() < REFUSED_WITHIN, "{what}");
        let Err(error) = result else {
            panic!("{what}: opened")
        };
        match &error {
            Error::UnsupportedKdf { request: r } => assert_eq!(*r, request, "{what}"),
            other => panic!("{what}: expected UnsupportedKdf, got {other:?}"),
        }
        let message = error.to_string();
        assert!(
            message.starts_with("the key derivation settings of this database cannot be used: "),
            "{message}"
        );
        assert!(
            !message.contains("KdfConfig") && !message.contains("too expensive"),
            "{message}"
        );
    }
}

#[test]
fn what_argon2_cannot_run_is_unsupported_whatever_the_options() {
    const TIB: u64 = 1024 * GIB;
    for (what, changes, uuid, request) in [
        ("8 TiB", vec![("M", 8 * TIB)], None, argon2d(8 * TIB, 2, 2)),
        (
            "4 TiB, the first size that does not fit",
            vec![("M", 4 * TIB)],
            None,
            argon2d(4 * TIB, 2, 2),
        ),
        (
            "2^33 passes",
            vec![("I", 1 << 33)],
            None,
            argon2d(MIB, 1 << 33, 2),
        ),
        (
            "both, with too many lanes as well",
            vec![("M", 8 * TIB), ("I", 1 << 33), ("P", 1000)],
            None,
            argon2d(8 * TIB, 1 << 33, 1000),
        ),
        (
            "Argon2id",
            vec![("M", 8 * TIB)],
            Some(ARGON2ID_UUID),
            KdfRequest::Argon2id {
                memory_bytes: 8 * TIB,
                iterations: 2,
                parallelism: 2,
            },
        ),
    ] {
        let data = kdbx4_with_kdf(ARGON2, &changes, uuid);
        // The request is still readable, and says it cannot be run.
        let read = kdf_request(&data).unwrap();
        assert_eq!(read, request, "{what}");
        assert!(!read.is_runnable(), "{what}");
        // By default, and after allowing exactly what the file asks for: the same answer, not a
        // limit that could be raised.
        assert_unsupported(what, &data, &OpenOptions::default(), request);
        assert_unsupported(
            what,
            &data,
            &OpenOptions::default().allowing_kdf(&request),
            request,
        );
        let unlimited = OpenOptions::default()
            .with_max_kdf_memory_bytes(u64::MAX)
            .with_max_kdf_parallelism(u32::MAX)
            .with_max_kdf_work(u64::MAX);
        assert_unsupported(what, &data, &unlimited, request);
    }
}

#[test]
fn the_largest_runnable_requests_are_still_runnable_requests() {
    // 4 TiB less one KiB fits Argon2's count of KiB: not unsupported, just over the limits.
    let memory = 4096 * GIB - 1024;
    let data = kdbx4_with_kdf(ARGON2, &[("M", memory), ("I", u64::from(u32::MAX))], None);
    assert_eq!(
        kdf_request(&data).unwrap(),
        argon2d(memory, u64::from(u32::MAX), 2)
    );
    assert!(kdf_request(&data).unwrap().is_runnable());
    assert!(matches!(
        Vault::from_bytes(&data, &right(ARGON2)),
        Err(Error::KdfTooExpensive {
            limit: KdfLimit::Argon2Memory { .. },
            ..
        })
    ));
}

#[test]
fn kdf_request_of_a_file_reads_the_file() {
    assert_eq!(
        vault::kdf_request_of_file(path(ARGON2)).unwrap(),
        kdf_request(&read(ARGON2)).unwrap()
    );
    let error = vault::kdf_request_of_file(path("no/such/file")).unwrap_err();
    assert!(matches!(error, Error::Io { .. }), "{error:?}");
}

#[test]
fn is_runnable_is_true_for_every_sample() {
    for name in [ARGON2, AES4, AES3] {
        assert!(kdf_request(&read(name)).unwrap().is_runnable(), "{name}");
    }
    assert!(KdfRequest::Aes { rounds: u64::MAX }.is_runnable());
}

#[test]
fn the_limits_are_inclusive() {
    // a limit is inclusive: a file that asks for exactly the limit is not refused (a file with a
    // lowered limit stands in for 500 million rounds, which would take minutes to run)
    let data = kdbx4_with_kdf(AES4, &[("R", 1000)], None);
    let options = OpenOptions::default().with_max_aes_rounds(1000);
    // the header was changed, so the HMAC does not match: past the limits, it is the key
    assert!(matches!(
        Vault::from_bytes_with(&data, &right(AES4), &options),
        Err(Error::WrongCredentials)
    ));
    let options = OpenOptions::default().with_max_aes_rounds(999);
    assert!(matches!(
        Vault::from_bytes_with(&data, &right(AES4), &options),
        Err(Error::KdfTooExpensive {
            limit: KdfLimit::AesRounds { max: 999 },
            ..
        })
    ));
}

#[test]
fn raised_options_let_a_crafted_file_get_to_the_key_check() {
    // 65 lanes of 1 MiB are cheap to run; with the limit raised the file is no longer refused
    // for its cost. Its header was altered, so the key does not match.
    let data = kdbx4_with_kdf(ARGON2, &[("P", 65)], None);
    let options = OpenOptions::default().with_max_kdf_parallelism(65);
    assert!(matches!(
        Vault::from_bytes_with(&data, &right(ARGON2), &options),
        Err(Error::WrongCredentials)
    ));
    // `allowing_kdf` does the same from what the error said
    let Err(Error::KdfTooExpensive { request, .. }) = Vault::from_bytes(&data, &right(ARGON2))
    else {
        panic!()
    };
    let options = OpenOptions::default().allowing_kdf(&request);
    assert_eq!(options.max_kdf_parallelism, 65);
    assert!(matches!(
        Vault::from_bytes_with(&data, &right(ARGON2), &options),
        Err(Error::WrongCredentials)
    ));
}

#[test]
fn what_is_refused_is_neither_a_wrong_key_nor_a_damaged_file() {
    let data = kdbx4_with_kdf(ARGON2, &[("M", 2 * GIB)], None);
    let error = Vault::from_bytes(&data, &right(ARGON2)).unwrap_err();
    assert!(!matches!(
        error,
        Error::WrongCredentials | Error::InvalidFile(_)
    ));
    assert_eq!(
        error.to_string(),
        "the key derivation of this database (Argon2d with 2 GiB of memory, 2 passes and 2 \
         lanes) is over the memory limit of 1 GiB"
    );
}

// ---------------------------------------------------------------------------------------------
// kdf_request
// ---------------------------------------------------------------------------------------------

#[test]
fn kdf_request_reports_what_each_sample_asks_for() {
    let aes = |rounds| KdfRequest::Aes { rounds };
    let expected: Vec<(&str, KdfRequest)> = vec![
        ("keepass2/authpass-kdbx4-binaries", argon2d(MIB, 2, 2)),
        ("keepass2/gokeepasslib-chacha-argon2", argon2d(MIB, 2, 2)),
        ("keepass2/gokeepasslib-kdbx41", argon2d(MIB, 2, 2)),
        ("keepass2/gokeepasslib-keyfile", argon2d(MIB, 2, 2)),
        ("keepass2/gokeepasslib-nocompression", argon2d(MIB, 2, 2)),
        ("keepass2/kdbxrs-argon2d-twofish", argon2d(64 * MIB, 2, 2)),
        ("keepass2/kdbxweb-demo-kdbx31", aes(6000)),
        ("keepass2/kdbxweb-kdbx41", aes(60000)),
        ("keepass2/keepasskit-attachments", argon2d(5 * MIB, 256, 2)),
        ("keepass2/keepasskit-kdbx41", aes(60000)),
        ("keepass2/keepassrs-kdbx41-aes", aes(100)),
        ("keepass2/keepassxc-browser", aes(1_000_000)),
        ("keepass2/keepassxc-demo", argon2d(128 * MIB, 6, 4)),
        ("keepass2/keepassxc-format300-kdbx30", aes(6000)),
        ("keepass2/keepassxc-format400", argon2d(MIB, 2, 2)),
        ("keepass2/keepassxc-newdatabase-kdbx31", aes(6000)),
        ("keepass2/pykeepass-test4", argon2d(64 * MIB, 1, 4)),
        ("keepassxc/authpass-binaries-kdbx31", aes(4_083_333)),
        ("keepassxc/authpass-tombstone", argon2d(64 * MIB, 3, 2)),
        ("keepassxc/cli-basic", aes(6_000_000)),
        ("keepassxc/kdbxrs-otp", argon2d(64 * MIB, 2, 2)),
        (
            "keepassxc/keepassjava2-argon2-customicon",
            argon2d(64 * MIB, 32, 2),
        ),
        ("keepassxc/keyfile", aes(6_382_978)),
        ("keepassxc/xml-rich", aes(6_382_978)),
        ("keeweb/authpass-kdbx4-keeweb", argon2d(MIB, 2, 1)),
        (
            "keeweb/authpass-keepassxcpasswords",
            argon2d(64 * MIB, 10, 2),
        ),
        ("keeweb/gokeepasslib-protected-binary-kdbx31", aes(300_000)),
        ("keeweb/gokeepasslib-protected-binary", argon2d(MIB, 2, 1)),
        ("strongbox/keepassjava2-customicon", aes(1_000_000)),
        ("strongbox/keepasskit-strongbox", argon2d(MIB, 2, 2)),
    ];
    assert_eq!(
        expected.len(),
        all_samples().len(),
        "a sample is not listed"
    );
    for (name, request) in expected {
        let started = Instant::now();
        assert_eq!(kdf_request(&read(name)).unwrap(), request, "{name}");
        assert!(started.elapsed() < REFUSED_WITHIN, "{name}");
    }
}

#[test]
fn kdf_request_of_something_that_is_not_a_database_is_invalid_file() {
    for data in [
        &b""[..],
        b"this is not a database",
        &[0x03, 0xd9, 0xa2, 0x9a],
    ] {
        assert!(matches!(kdf_request(data), Err(Error::InvalidFile(_))));
    }
    let data = read(ARGON2);
    assert!(matches!(
        kdf_request(&data[..20]),
        Err(Error::InvalidFile(_))
    ));
}

#[test]
fn the_defaults_are_the_forks() {
    let options = OpenOptions::default();
    assert_eq!(options.max_kdf_memory_bytes, GIB);
    assert_eq!(options.max_kdf_parallelism, 64);
    assert_eq!(options.max_kdf_work, 64 * 1024 * 1024);
    assert_eq!(options.max_aes_rounds, 500_000_000);
    assert_eq!(options.max_decompressed_bytes, GIB);
    assert_eq!(options.max_group_depth, 128);
}

#[test]
fn allowing_a_request_raises_and_never_lowers() {
    let options = OpenOptions::default();
    // inside the defaults: nothing changes
    assert_eq!(options.clone().allowing_kdf(&argon2d(MIB, 2, 2)), options);
    assert_eq!(
        options
            .clone()
            .allowing_kdf(&KdfRequest::Aes { rounds: 10 }),
        options
    );

    let raised = options.clone().allowing_kdf(&argon2d(2 * GIB, 100, 128));
    assert_eq!(raised.max_kdf_memory_bytes, 2 * GIB);
    assert_eq!(raised.max_kdf_parallelism, 128);
    assert_eq!(raised.max_kdf_work, 2 * 1024 * 1024 * 100);
    assert_eq!(raised.max_aes_rounds, options.max_aes_rounds);
    assert_eq!(
        raised.max_decompressed_bytes,
        options.max_decompressed_bytes
    );
    assert_eq!(raised.max_group_depth, options.max_group_depth);

    let raised = options.clone().allowing_kdf(&KdfRequest::Aes {
        rounds: 600_000_000,
    });
    assert_eq!(raised.max_aes_rounds, 600_000_000);
    assert_eq!(raised.max_kdf_memory_bytes, options.max_kdf_memory_bytes);
}

// ---------------------------------------------------------------------------------------------
// Real samples against limits lowered below what they ask for
// ---------------------------------------------------------------------------------------------

/// `sample` fails with `options` for `limit` and with the request it really makes, with the
/// right credentials and with wrong ones, and opens once the options allow that request.
fn lowered(sample: &str, options: OpenOptions, request: KdfRequest, limit: KdfLimit) {
    let bytes = read(sample);
    assert_eq!(kdf_request(&bytes).unwrap(), request, "{sample}");

    for credentials in [right(sample), wrong(sample)] {
        match Vault::from_bytes_with(&bytes, &credentials, &options) {
            Err(Error::KdfTooExpensive {
                request: r,
                limit: l,
            }) => {
                assert_eq!(r, request, "{sample}");
                assert_eq!(l, limit, "{sample}");
            }
            other => panic!("{sample}: expected KdfTooExpensive, got {other:?}"),
        }
    }
    // the same through a file
    assert!(matches!(
        Vault::open_with(path(sample), &right(sample), &options),
        Err(Error::KdfTooExpensive { .. })
    ));

    // the default options accept it
    Vault::from_bytes(&bytes, &right(sample)).unwrap();
    // raised options accept it, and so do the ones the request itself asks for
    let raised = options.allowing_kdf(&request);
    Vault::from_bytes_with(&bytes, &right(sample), &raised).unwrap();
    Vault::open_with(path(sample), &right(sample), &raised).unwrap();
    // and the wrong password is a wrong password again, now that the limit is out of the way
    assert!(matches!(
        Vault::from_bytes_with(&bytes, &wrong(sample), &raised),
        Err(Error::WrongCredentials)
    ));
}

#[test]
fn a_sample_over_a_lowered_memory_limit() {
    lowered(
        ARGON2,
        OpenOptions::default().with_max_kdf_memory_bytes(MIB - 1024),
        argon2d(MIB, 2, 2),
        KdfLimit::Argon2Memory {
            max_bytes: MIB - 1024,
        },
    );
}

#[test]
fn a_sample_over_a_lowered_parallelism_limit() {
    lowered(
        ARGON2,
        OpenOptions::default().with_max_kdf_parallelism(1),
        argon2d(MIB, 2, 2),
        KdfLimit::Argon2Parallelism { max: 1 },
    );
}

#[test]
fn a_sample_over_a_lowered_work_limit() {
    // 1 MiB is 1024 KiB, two passes: 2048
    lowered(
        ARGON2,
        OpenOptions::default().with_max_kdf_work(2047),
        argon2d(MIB, 2, 2),
        KdfLimit::Argon2Work { max: 2047 },
    );
}

#[test]
fn a_sample_over_a_lowered_rounds_limit() {
    lowered(
        AES4,
        OpenOptions::default().with_max_aes_rounds(99),
        KdfRequest::Aes { rounds: 100 },
        KdfLimit::AesRounds { max: 99 },
    );
    lowered(
        AES3,
        OpenOptions::default().with_max_aes_rounds(5999),
        KdfRequest::Aes { rounds: 6000 },
        KdfLimit::AesRounds { max: 5999 },
    );
}

#[test]
fn a_sample_over_a_lowered_size_limit() {
    for sample in [AES4, AES3, ARGON2] {
        let bytes = read(sample);
        let options = OpenOptions::default().with_max_decompressed_bytes(100);
        match Vault::from_bytes_with(&bytes, &right(sample), &options) {
            Err(error @ Error::TooLarge { limit: 100 }) => {
                assert_eq!(
                    error.to_string(),
                    "the database holds more than 100 bytes of data once decompressed"
                );
            }
            other => panic!("{sample}: expected TooLarge, got {other:?}"),
        }
        Vault::from_bytes(&bytes, &right(sample)).unwrap();
        let options = OpenOptions::default().with_max_decompressed_bytes(10 * MIB);
        Vault::from_bytes_with(&bytes, &right(sample), &options).unwrap();
    }
}

// ---------------------------------------------------------------------------------------------
// Nesting
// ---------------------------------------------------------------------------------------------

/// A database with `depth` groups, the root and then one in the other, with the cheap key
/// derivation of a sample, saved without a limit on the depth of 1000.
fn nested(depth: usize) -> (Vec<u8>, Credentials) {
    let cheap = kdbx::open(&read(AES4), &right(AES4)).unwrap();
    let mut db = kdbx::new_database("deep");
    db.config.kdf_config = cheap.config.kdf_config.clone();
    let mut id = db.root().id();
    for level in 1..depth {
        let mut group = db.group_mut(id).unwrap();
        let mut child = group.add_group();
        child.name = format!("level {level}");
        child
            .add_entry()
            .set_unprotected("Title", format!("entry {level}"));
        id = child.id();
    }
    assert_eq!(db.max_group_depth(), depth);
    let credentials = Credentials::password("deep");
    let limits = kdbx::OpenLimits::default().with_max_group_depth(1000);
    let bytes = kdbx::save_with_limits(&db, &credentials, &limits).unwrap();
    (bytes, credentials)
}

#[test]
fn nesting_over_a_lowered_depth_limit_is_refused() {
    let (bytes, credentials) = nested(10);
    Vault::from_bytes(&bytes, &credentials).unwrap();

    let options = OpenOptions::default().with_max_group_depth(9);
    match Vault::from_bytes_with(&bytes, &credentials, &options) {
        Err(error @ Error::TooDeeplyNested { limit: 9 }) => {
            assert_eq!(
                error.to_string(),
                "groups are nested more than 9 levels deep"
            );
        }
        other => panic!("expected TooDeeplyNested, got {other:?}"),
    }
    // the root counts as level 1: 10 levels are within a limit of 10
    let options = OpenOptions::default().with_max_group_depth(10);
    Vault::from_bytes_with(&bytes, &credentials, &options).unwrap();
}

#[test]
fn a_raised_depth_opens_saves_and_reopens() {
    let (bytes, credentials) = nested(130);

    // by default: refused, and the default is 128
    assert!(matches!(
        Vault::from_bytes(&bytes, &credentials),
        Err(Error::TooDeeplyNested { limit: 128 })
    ));
    // `kdbx::save` with the default limit refuses such a database as well
    let opened = kdbx::open_with_limits(
        &bytes,
        &credentials,
        &kdbx::OpenLimits::default().with_max_group_depth(200),
    )
    .unwrap();
    assert!(matches!(
        kdbx::save(&opened, &credentials),
        Err(kdbx::Error::GroupNestingTooDeep { limit: 128 })
    ));

    let options = OpenOptions::default().with_max_group_depth(200);
    let vault = Vault::from_bytes_with(&bytes, &credentials, &options).unwrap();
    // the vault saves with the options it was opened with
    let saved = vault.to_bytes().unwrap();
    assert!(matches!(
        Vault::from_bytes(&saved, &credentials),
        Err(Error::TooDeeplyNested { limit: 128 })
    ));
    let again = Vault::from_bytes_with(&saved, &credentials, &options).unwrap();
    assert!(!again.to_bytes().unwrap().is_empty());

    // exactly as deep as the database is
    let options = OpenOptions::default().with_max_group_depth(130);
    Vault::from_bytes_with(&saved, &credentials, &options)
        .unwrap()
        .to_bytes()
        .unwrap();
}

#[test]
fn the_options_a_vault_was_opened_with_are_kept_for_saving() {
    // opened with the default, saved with the default: the database is within it
    let (bytes, credentials) = nested(20);
    let vault = Vault::from_bytes(&bytes, &credentials).unwrap();
    let saved = vault.to_bytes().unwrap();
    Vault::from_bytes(&saved, &credentials).unwrap();

    // a vault that was opened with a depth limit of 20 refuses nothing at 20
    let options = OpenOptions::default().with_max_group_depth(20);
    let vault = Vault::from_bytes_with(&bytes, &credentials, &options).unwrap();
    vault.to_bytes().unwrap();
}

// ---------------------------------------------------------------------------------------------
// The end of a KDBX 4 file
// ---------------------------------------------------------------------------------------------

#[test]
fn a_kdbx4_file_without_its_terminator_block_is_damaged() {
    // The last block of a KDBX 4 file is empty: its HMAC (32 bytes) and a size of zero (4 bytes).
    // Without it the stream merely stops, and whoever cut it off needed no key to do so.
    //
    // One sample as it was written by its own client, and one as our writer saves it. (Not every
    // sample ends with the block: `gokeepasslib-kdbx41` has bytes after it, which are ignored, so
    // cutting 36 bytes off it does not remove the terminator.)
    let vault = Vault::from_bytes(&read(ARGON2), &right(ARGON2)).unwrap();
    let ours = vault.to_bytes().unwrap();
    let theirs = read(AES4);

    for (label, bytes, credentials) in [
        ("sample", theirs, right(AES4)),
        ("saved", ours, right(ARGON2)),
    ] {
        assert_eq!(&bytes[bytes.len() - 4..], &[0, 0, 0, 0], "{label}");
        Vault::from_bytes(&bytes, &credentials).unwrap();

        let cut = &bytes[..bytes.len() - 36];
        match Vault::from_bytes(cut, &credentials) {
            Err(Error::InvalidFile(_)) => {}
            other => panic!("{label}: expected InvalidFile, got {other:?}"),
        }
    }
}
