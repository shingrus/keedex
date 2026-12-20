//! Tells what a .kdbx file is: format version, the client that wrote it last (`Meta/Generator`)
//! and how much is in it. Used to vet sample databases before they become fixtures.
//!
//! Usage: `PROBE_PASSWORDS=a,demo cargo run -p kdbx --example probe -- file.kdbx ...`
//! Key files are looked for next to each database, by name prefix.

use std::path::{Path, PathBuf};

use kdbx::Credentials;

fn main() {
    let passwords: Vec<String> = std::env::var("PROBE_PASSWORDS")
        .unwrap_or_else(|_| "keedex-test".to_string())
        .split(',')
        .map(str::to_string)
        .collect();

    for path in std::env::args().skip(1).map(PathBuf::from) {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let Ok(data) = std::fs::read(&path) else {
            println!("{name}\tunreadable");
            continue;
        };
        let version = kdbx::version(&data).map_or("not kdbx".to_string(), |v| v.to_string());

        let mut key_files: Vec<Option<PathBuf>> = vec![None];
        key_files.extend(sibling_key_files(&path).into_iter().map(Some));

        let mut opened = false;
        'search: for key_file in &key_files {
            let key_data = key_file.as_ref().and_then(|p| std::fs::read(p).ok());
            let candidates = passwords
                .iter()
                .map(Some)
                .chain(key_data.is_some().then_some(None));
            for password in candidates {
                let mut credentials = Credentials::default();
                if let Some(password) = password {
                    credentials = credentials.with_password(password.clone());
                }
                if let Some(key_data) = &key_data {
                    credentials = credentials.with_key_file(key_data.clone());
                }
                let Ok(db) = kdbx::open(&data, &credentials) else {
                    continue;
                };
                let history: usize = db
                    .iter_all_entries()
                    .map(|e| e.history.as_ref().map_or(0, |h| h.get_entries().len()))
                    .sum();
                println!(
                    "{name}\t{version}\tgenerator={}\tpassword={}\tkeyfile={}\tgroups={} entries={} history={} attachments={} icons={} deleted={}",
                    db.meta.generator.as_deref().unwrap_or("-"),
                    password.map_or("<none>", |p| p.as_str()),
                    key_file.as_ref().map_or("-".to_string(), |p| p
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned()),
                    db.num_groups(),
                    db.num_entries(),
                    history,
                    db.num_attachments(),
                    db.num_custom_icons(),
                    db.deleted_objects.len(),
                );
                opened = true;
                break 'search;
            }
        }
        if !opened {
            println!("{name}\t{version}\tNOT OPENED");
        }
    }
}

fn sibling_key_files(database: &Path) -> Vec<PathBuf> {
    let stem = database
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let Some(dir) = database.parent() else {
        return Vec::new();
    };
    let Ok(read) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = read
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "key" || e == "keyx"))
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with(&stem))
        })
        .collect();
    found.sort();
    found
}
