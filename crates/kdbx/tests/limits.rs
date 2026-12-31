//! The limits of `keepass` as `kdbx` reports them, in `kdbx`'s own types.

use kdbx::{Credentials, Error, KdfLimit, KdfRequest, OpenLimits};

fn sample() -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../samples/keepass2/gokeepasslib-kdbx41.kdbx");
    std::fs::read(path).unwrap()
}

fn credentials() -> Credentials {
    Credentials::password("abcdefg12345678")
}

#[test]
fn the_default_limits_are_those_of_keepass() {
    let limits = OpenLimits::default();
    assert_eq!(limits.max_kdf_memory_bytes, 1 << 30);
    assert_eq!(limits.max_kdf_parallelism, 64);
    assert_eq!(limits.max_kdf_work, 64 * 1024 * 1024);
    assert_eq!(limits.max_aes_rounds, 500_000_000);
    assert_eq!(limits.max_decompressed_bytes, 1 << 30);
    assert_eq!(limits.max_group_depth, 128);
}

#[test]
fn what_a_sample_asks_for_is_in_the_error_and_in_kdf_request() {
    let data = sample();
    let request = KdfRequest::Argon2d {
        memory_bytes: 1 << 20,
        iterations: 2,
        parallelism: 2,
    };
    assert_eq!(kdbx::kdf_request(&data).unwrap(), request);

    let limits = OpenLimits::default().with_max_kdf_parallelism(1);
    match kdbx::open_with_limits(&data, &credentials(), &limits) {
        Err(Error::KdfTooExpensive {
            request: r,
            limit: KdfLimit::Argon2Parallelism { max: 1 },
        }) => assert_eq!(r, request),
        other => panic!("{other:?}"),
    }
    // the limit is looked at before the key
    assert!(matches!(
        kdbx::open_with_limits(&data, &Credentials::password("wrong"), &limits),
        Err(Error::KdfTooExpensive { .. })
    ));

    let raised = limits.allowing_kdf(&request);
    assert!(kdbx::open_with_limits(&data, &credentials(), &raised).is_ok());
}

#[test]
fn the_other_limits_have_their_own_errors() {
    let data = sample();
    let limits = OpenLimits::default().with_max_decompressed_bytes(10);
    assert!(matches!(
        kdbx::open_with_limits(&data, &credentials(), &limits),
        Err(Error::DecompressedTooLarge { limit: 10 })
    ));

    // the sample is nested two levels deep or more: a limit of 1 is below it
    let limits = OpenLimits::default().with_max_group_depth(1);
    let db = kdbx::open(&data, &credentials()).unwrap();
    assert!(db.max_group_depth() > 1);
    assert!(matches!(
        kdbx::open_with_limits(&data, &credentials(), &limits),
        Err(Error::GroupNestingTooDeep { limit: 1 })
    ));
    // saving applies the depth limit too
    assert!(matches!(
        kdbx::save_with_limits(&db, &credentials(), &limits),
        Err(Error::GroupNestingTooDeep { limit: 1 })
    ));
}

#[test]
fn sizes_are_shown_in_the_unit_that_fits() {
    assert_eq!(kdbx::format_bytes(2 << 30), "2 GiB");
    assert_eq!(kdbx::format_bytes(64 << 20), "64 MiB");
    assert_eq!(kdbx::format_bytes(100 << 10), "100 KiB");
    assert_eq!(kdbx::format_bytes((1 << 20) + 1), "1 MiB");
    assert_eq!(kdbx::format_bytes(3 << 29), "1.5 GiB");
    assert_eq!(kdbx::format_bytes(8 << 40), "8 TiB");
    assert_eq!(kdbx::format_bytes(1), "1 byte");
    assert_eq!(kdbx::format_bytes(0), "0 bytes");
}

/// A database whose key derivation asks for `memory` bytes and `iterations` passes.
fn database_asking_for(memory: u64, iterations: u64) -> kdbx::Database {
    use keepass::config::KdfConfig;
    let mut db = kdbx::new_database("Unrunnable");
    let KdfConfig::Argon2 {
        memory: m,
        iterations: i,
        ..
    } = &mut db.config.kdf_config
    else {
        panic!("new databases use Argon2d");
    };
    (*m, *i) = (memory, iterations);
    db
}

#[test]
fn saving_what_cannot_be_run_is_unsupported_kdf() {
    for (memory, iterations) in [(8u64 << 40, 2), (1 << 20, 1 << 33)] {
        let db = database_asking_for(memory, iterations);
        match kdbx::save(&db, &credentials()) {
            Err(Error::UnsupportedKdf { request }) => {
                assert!(!request.is_runnable());
                let message = Error::UnsupportedKdf { request }.to_string();
                assert!(!message.contains("KdfConfig"), "{message}");
            }
            other => panic!("{:?}", other.map(|_| ())),
        }
    }
}
