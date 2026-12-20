//! Comparison of what the raw XML cannot show: the plaintext of protected values, the content of
//! attachments, and the settings in the file header.

use kdbx::Database;
use kdbx::db::EntryRef;

use super::{Finding, Kind, short};

pub fn diff(a: &Database, b: &Database) -> Vec<Finding> {
    let mut out = Vec::new();

    let config = [
        (
            "format version",
            format!("{}", a.config.version),
            format!("{}", b.config.version),
        ),
        (
            "outer cipher",
            format!("{:?}", a.config.outer_cipher_config),
            format!("{:?}", b.config.outer_cipher_config),
        ),
        (
            "compression",
            format!("{:?}", a.config.compression_config),
            format!("{:?}", b.config.compression_config),
        ),
        (
            "inner cipher",
            format!("{:?}", a.config.inner_cipher_config),
            format!("{:?}", b.config.inner_cipher_config),
        ),
        (
            "key derivation",
            format!("{:?}", a.config.kdf_config),
            format!("{:?}", b.config.kdf_config),
        ),
    ];
    // A dictionary: compared as one, since its debug output has no fixed order.
    if a.config.public_custom_data != b.config.public_custom_data {
        out.push(Finding::new(
            Kind::Changed,
            "Header/public custom data",
            format!(
                "{:?} → {:?}",
                a.config.public_custom_data, b.config.public_custom_data
            ),
        ));
    }
    for (name, before, after) in config {
        if before != after {
            // `kdbx::save` upgrades older databases on purpose: 4.1 is the only version it
            // writes. Upgrading from KDBX 3 also moves protected values to ChaCha20.
            let from_3 = format!("{}", a.config.version).starts_with("KDBX3.");
            let upgrade = (name == "format version" && after == "KDBX4.1")
                || (name == "inner cipher" && from_3 && after == "ChaCha20");
            out.push(Finding::new(
                if upgrade {
                    Kind::Expected
                } else {
                    Kind::Changed
                },
                format!("Header/{name}"),
                format!("{before} → {after}"),
            ));
        }
    }

    if a.num_attachments() != b.num_attachments() {
        out.push(Finding::new(
            Kind::Changed,
            "Header/attachment pool",
            format!(
                "{} attachments → {}",
                a.num_attachments(),
                b.num_attachments()
            ),
        ));
    }

    for entry in a.iter_all_entries() {
        let label = format!("Entry \"{}\"", entry.get_title().unwrap_or_default());
        let Some(other) = b.entry(entry.id()) else {
            out.push(Finding::new(Kind::Lost, label, "entry is gone"));
            continue;
        };
        version(&entry, &other, &label, &mut out);

        let count = |e: &EntryRef<'_>| e.history.as_ref().map_or(0, |h| h.get_entries().len());
        if count(&entry) != count(&other) {
            out.push(Finding::new(
                Kind::Changed,
                format!("{label}/History"),
                format!("{} versions → {}", count(&entry), count(&other)),
            ));
        }
        for index in 0..count(&entry) {
            if let (Some(old_a), Some(old_b)) = (entry.historical(index), other.historical(index)) {
                version(
                    &old_a,
                    &old_b,
                    &format!("{label}/History/version #{}", index + 1),
                    &mut out,
                );
            }
        }
    }

    out
}

/// One version of an entry: its protected values and its attachments.
fn version(a: &EntryRef<'_>, b: &EntryRef<'_>, label: &str, out: &mut Vec<Finding>) {
    for (key, value) in &a.fields {
        if !value.is_protected() {
            continue; // unprotected values are plain text in the XML and compared there
        }
        let path = format!("{label}/String \"{key}\" (protected value)");
        match b.fields.get(key) {
            None => out.push(Finding::new(Kind::Lost, path, "value is gone")),
            Some(other) if other.get() != value.get() => out.push(Finding::new(
                Kind::Changed,
                path,
                format!(
                    "{} chars → {} chars, content differs",
                    value.get().len(),
                    other.get().len()
                ),
            )),
            _ => {}
        }
    }

    let attachments_b: Vec<_> = b.attachments_named().collect();
    for (name, attachment) in a.attachments_named() {
        let path = format!("{label}/Attachment \"{}\"", short(name));
        match attachments_b.iter().find(|(other, _)| *other == name) {
            None => out.push(Finding::new(
                Kind::Lost,
                path,
                format!("{} bytes", attachment.data.get().len()),
            )),
            Some((_, other)) => {
                if other.data.get() != attachment.data.get() {
                    out.push(Finding::new(
                        Kind::Changed,
                        path.clone(),
                        format!(
                            "{} bytes → {} bytes, content differs",
                            attachment.data.get().len(),
                            other.data.get().len()
                        ),
                    ));
                }
                if other.data.is_protected() != attachment.data.is_protected() {
                    out.push(Finding::new(
                        Kind::Changed,
                        path,
                        format!(
                            "protected flag {} → {}",
                            attachment.data.is_protected(),
                            other.data.is_protected()
                        ),
                    ));
                }
            }
        }
    }
    for (name, _) in &attachments_b {
        if !a.attachments_named().any(|(other, _)| other == *name) {
            out.push(Finding::new(
                Kind::Added,
                format!("{label}/Attachment \"{}\"", short(name)),
                "not in the original",
            ));
        }
    }
}
