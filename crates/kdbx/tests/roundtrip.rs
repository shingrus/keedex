//! Round-trip test: can we save databases made by other clients without losing data?
//!
//! For every sample in `samples/<client>/`: open, add one entry, save, reopen, and compare
//! everything else with the original. Any difference fails the test and names the item.
//!
//! Three comparisons run per sample:
//!   1. the raw inner XML of both files, element by element;
//!   2. protected values, attachments and header settings, through the parsed model;
//!   3. when `keepassxc-cli` is installed, KeePassXC's own XML export of both files, which also
//!      proves that KeePassXC can open what we wrote.
//!
//! The saved files and a report are left in `target/roundtrip/`.
//!
//! Sample conventions: password `keedex-test`, or the content of `<name>.password`; an empty
//! `<name>.nopassword` for key-file-only databases; key file in `<name>.key` or `<name>.keyx`.

mod support;

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use kdbx::Credentials;
use kdbx::db::fields;
use support::{Finding, Kind, xmldiff};

const CLIENTS: [(&str, &str); 5] = [
    ("keepass2", "KeePass 2"),
    ("keepassxc", "KeePassXC"),
    ("strongbox", "Strongbox"),
    ("keepassdx", "KeePassDX"),
    ("keeweb", "KeeWeb"),
];

const DEFAULT_PASSWORD: &str = "keedex-test";

/// Changes a save is supposed to make.
const EXPECTED: [(&str, Kind, &str); 3] = [
    (
        "Meta/HeaderHash",
        Kind::Lost,
        "KDBX 3 only; KDBX 4 authenticates the header outside the XML",
    ),
    (
        "Meta/Binaries",
        Kind::Lost,
        "KDBX 3 keeps attachments here, KDBX 4 in the inner header; content is compared below",
    ),
    (
        "Meta/SettingsChanged",
        Kind::Added,
        "new in KDBX 4; stamped when a KDBX 3 database is upgraded",
    ),
];

/// Known differences we decided to live with (2026-12-20). They change nothing a user sees.
///
/// 1. A client may leave out an item's `Times`, or the `ExpiryTime` in it (Strongbox does).
///    keepass-rs always writes an expiry time, so a placeholder appears. `Expires` is not
///    touched, so nothing starts to expire.
/// 2. An entry may point at a custom icon the database no longer holds (seen in an old history
///    version written by KeePass 2). The dangling reference is dropped. A reference to an icon
///    that does exist is never accepted as lost.
fn accept_known(findings: &mut [Finding], icons_in_original: &std::collections::BTreeSet<String>) {
    for finding in findings {
        let reason = match finding.kind {
            Kind::Added
                if finding.path.ends_with("/Times")
                    || finding.path.ends_with("/Times/ExpiryTime") =>
            {
                "placeholder expiry time where the file had none"
            }
            Kind::Lost if finding.path.ends_with("/CustomIconUUID") => {
                let uuid = finding
                    .detail
                    .trim_start_matches("was \"")
                    .trim_end_matches('"');
                if icons_in_original.contains(uuid) {
                    continue;
                }
                "reference to a custom icon the database does not hold"
            }
            _ => continue,
        };
        finding.kind = Kind::Accepted;
        finding.detail = format!("{} ({reason})", finding.detail);
    }
}

struct Sample {
    path: PathBuf,
    name: String,
    password: Option<String>,
    key_file: Option<PathBuf>,
}

impl Sample {
    fn credentials(&self) -> Credentials {
        let mut credentials = Credentials::default();
        if let Some(password) = &self.password {
            credentials = credentials.with_password(password.clone());
        }
        if let Some(path) = &self.key_file {
            credentials = credentials.with_key_file(std::fs::read(path).expect("read key file"));
        }
        credentials
    }
}

struct Outcome {
    name: String,
    version: String,
    /// Why the round trip could not be completed, if it could not.
    blocked: Option<String>,
    xml: Vec<Finding>,
    model: Vec<Finding>,
    /// `None` when keepassxc-cli is not installed.
    keepassxc: Option<Result<Vec<Finding>, String>>,
}

impl Outcome {
    fn failures(&self) -> usize {
        let count = |f: &[Finding]| f.iter().filter(|f| f.kind.is_failure()).count();
        usize::from(self.blocked.is_some())
            + count(&self.xml)
            + count(&self.model)
            + match &self.keepassxc {
                Some(Ok(findings)) => count(findings),
                Some(Err(_)) => 1,
                None => 0,
            }
    }
}

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn samples(client: &str) -> Vec<Sample> {
    let dir = workspace().join("samples").join(client);
    let Ok(read) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = read
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "kdbx"))
        .collect();
    paths.sort();

    paths
        .into_iter()
        .map(|path| {
            let sibling = |ext: &str| path.with_extension(ext);
            let password = if sibling("nopassword").exists() {
                None
            } else if let Ok(custom) = std::fs::read_to_string(sibling("password")) {
                Some(custom.trim_end_matches(['\r', '\n']).to_string())
            } else {
                Some(DEFAULT_PASSWORD.to_string())
            };
            Sample {
                name: path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                password,
                key_file: ["key", "keyx"]
                    .iter()
                    .map(|e| sibling(e))
                    .find(|p| p.exists()),
                path,
            }
        })
        .collect()
}

fn base64_uuid(uuid: uuid_bytes::Bytes) -> String {
    uuid_bytes::encode(uuid)
}

/// Base64 without a dependency: UUIDs in KDBX XML are the 16 raw bytes in standard base64.
mod uuid_bytes {
    pub type Bytes = [u8; 16];

    pub fn encode(bytes: Bytes) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            out.push(TABLE[(n >> 18) as usize & 63] as char);
            out.push(TABLE[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 {
                TABLE[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[n as usize & 63] as char
            } else {
                '='
            });
        }
        out
    }
}

fn round_trip(client: &str, sample: &Sample) -> Outcome {
    let mut outcome = Outcome {
        name: sample.name.clone(),
        version: "unknown".to_string(),
        blocked: None,
        xml: Vec::new(),
        model: Vec::new(),
        keepassxc: None,
    };
    let credentials = sample.credentials();
    let original = std::fs::read(&sample.path).expect("read sample");

    if let Ok(version) = kdbx::version(&original) {
        outcome.version = version.to_string();
    }

    let db = match kdbx::open(&original, &credentials) {
        Ok(db) => db,
        Err(e) => {
            outcome.blocked = Some(format!("cannot open: {e}"));
            return outcome;
        }
    };

    // The one change the test makes.
    let mut changed = db.clone();
    let added = {
        let mut root = changed.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, "keedex round-trip probe");
        entry.set_unprotected(fields::USERNAME, "probe");
        entry.set_protected(fields::PASSWORD, "probe-password");
        entry.id().uuid()
    };

    let saved = match kdbx::save(&changed, &credentials) {
        Ok(saved) => saved,
        Err(e) => {
            outcome.blocked = Some(format!("cannot save: {e}"));
            return outcome;
        }
    };

    let out_dir = workspace().join("target/roundtrip").join(client);
    std::fs::create_dir_all(&out_dir).expect("create output directory");
    let saved_path = out_dir.join(&sample.name);
    std::fs::write(&saved_path, &saved).expect("write saved database");
    if let Some(key_file) = &sample.key_file {
        let _ = std::fs::copy(
            key_file,
            out_dir.join(key_file.file_name().unwrap_or_default()),
        );
    }

    let reopened = match kdbx::open(&saved, &credentials) {
        Ok(db) => db,
        Err(e) => {
            outcome.blocked = Some(format!("cannot reopen what was saved: {e}"));
            return outcome;
        }
    };
    if reopened
        .entry(kdbx::db::EntryId::from_uuid(added))
        .is_none()
    {
        outcome.xml.push(Finding::new(
            Kind::Lost,
            "probe entry",
            "the entry the test added is not in the saved file",
        ));
    }

    let options = xmldiff::Options {
        added_entries: vec![base64_uuid(*added.as_bytes())],
        expected: EXPECTED.to_vec(),
        compare_protected_text: false,
    };
    let parsed = kdbx::inner_xml(&original, &credentials)
        .map_err(|e| e.to_string())
        .and_then(|xml| xmldiff::parse(&xml))
        .and_then(|a| {
            let xml = kdbx::inner_xml(&saved, &credentials).map_err(|e| e.to_string())?;
            Ok((a, xmldiff::parse(&xml)?))
        });
    // Every element the original file really holds, to tell them from values a client makes up.
    let mut in_original = std::collections::BTreeSet::new();
    let mut icons = std::collections::BTreeSet::new();
    match parsed {
        Ok((a, b)) => {
            in_original = xmldiff::paths(&a);
            icons = xmldiff::custom_icon_uuids(&a);
            outcome.xml.extend(xmldiff::diff(&a, &b, &options));
            accept_known(&mut outcome.xml, &icons);
        }
        Err(e) => outcome.blocked = Some(format!("cannot compare the inner XML: {e}")),
    }

    outcome.model = support::model::diff(&db, &reopened);

    if let Some(cli) = keepassxc_cli() {
        let export =
            |path: &Path| keepassxc_export(&cli, path, sample).and_then(|xml| xmldiff::parse(&xml));
        outcome.keepassxc = Some(export(&sample.path).and_then(|a| {
            let b = export(&saved_path)
                .map_err(|e| format!("KeePassXC cannot open the saved file: {e}"))?;
            let options = xmldiff::Options {
                compare_protected_text: true,
                ..options
            };
            // KeePassXC stamps `_LAST_MODIFIED` custom data with the time it loaded the file, so
            // two exports of one file already differ there. In the same way it fills in
            // timestamps the file does not have with the current time: a changed value at a
            // place the original file has no element for is KeePassXC's own invention, and the
            // raw XML comparison already reports what we wrote there.
            let mut findings = xmldiff::diff(&a, &b, &options);
            findings.retain(|f| {
                !f.path.contains("Item \"_LAST_MODIFIED\"/Value")
                    && !(f.kind == Kind::Changed && !in_original.contains(&f.path))
            });
            accept_known(&mut findings, &icons);
            Ok(findings)
        }));
    }

    outcome
}

fn keepassxc_cli() -> Option<PathBuf> {
    let candidates = [
        std::env::var_os("KEEPASSXC_CLI").map(PathBuf::from),
        Some(PathBuf::from(
            "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli",
        )),
        Some(PathBuf::from("/usr/bin/keepassxc-cli")),
        Some(PathBuf::from("/opt/homebrew/bin/keepassxc-cli")),
    ];
    candidates.into_iter().flatten().find(|p| p.exists())
}

/// KeePassXC's XML export: its own reading of the file, with protected values in plain text.
fn keepassxc_export(cli: &Path, database: &Path, sample: &Sample) -> Result<Vec<u8>, String> {
    let mut command = Command::new(cli);
    command.args(["export", "-q", "-f", "xml"]);
    if let Some(key_file) = &sample.key_file {
        command.arg("-k").arg(key_file);
    }
    if sample.password.is_none() {
        command.arg("--no-password");
    }
    let mut child = command
        .arg(database)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let (Some(mut stdin), Some(password)) = (child.stdin.take(), &sample.password) {
        let _ = writeln!(stdin, "{password}");
    }
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(output.stdout)
}

/// The last step of a path with names removed, so that the same kind of finding on different
/// entries groups together: `IconID`, `<String> order`, `String/Value`.
fn shape(path: &str) -> String {
    let last = path.rsplit('/').next().unwrap_or(path);
    let last = last.split(" \"").next().unwrap_or(last);
    last.split(" #").next().unwrap_or(last).to_string()
}

/// Findings of one comparison: failures in full (up to five per kind of item), notes as counts.
fn section(report: &mut String, title: &str, findings: &[Finding]) {
    let failures = findings.iter().filter(|f| f.kind.is_failure()).count();
    let _ = writeln!(
        report,
        "\n{title}: {failures} differences, {} notes",
        findings.len() - failures
    );

    let mut groups: std::collections::BTreeMap<(Kind, String), Vec<&Finding>> = Default::default();
    for finding in findings {
        groups
            .entry((finding.kind, shape(&finding.path)))
            .or_default()
            .push(finding);
    }
    for ((kind, shape), items) in groups {
        if kind.is_failure() {
            let _ = writeln!(report, "- {kind} `{shape}`, {} times:", items.len());
            for finding in items.iter().take(5) {
                let _ = writeln!(report, "  - `{}`: {}", finding.path, finding.detail);
            }
            if items.len() > 5 {
                let _ = writeln!(report, "  - and {} more", items.len() - 5);
            }
        } else {
            let _ = writeln!(
                report,
                "- {kind}: `{shape}`, {} times, e.g. {}",
                items.len(),
                items[0].detail
            );
        }
    }
}

#[test]
fn saving_keeps_everything_other_clients_wrote() {
    let mut report = String::new();
    let mut summary = String::from(
        "# Round-trip report\n\n| Client | Sample | Format | Result |\n|---|---|---|---|\n",
    );
    let mut failures = 0;

    for (dir, client) in CLIENTS {
        let _ = writeln!(report, "\n## {client}");
        let samples = samples(dir);
        if samples.is_empty() {
            let _ = writeln!(report, "\nNo samples in `samples/{dir}/`: not tested.");
            let _ = writeln!(summary, "| {client} | none | | not tested |");
            continue;
        }
        for sample in samples {
            let outcome = round_trip(dir, &sample);
            failures += outcome.failures();
            let result = match (&outcome.blocked, outcome.failures()) {
                (Some(reason), _) => format!("BLOCKED: {reason}"),
                (None, 0) => "nothing lost".to_string(),
                (None, n) => format!("{n} differences"),
            };
            let _ = writeln!(
                summary,
                "| {client} | {} | {} | {result} |",
                outcome.name, outcome.version
            );
            let _ = writeln!(report, "\n### {} ({})", outcome.name, outcome.version);
            if let Some(reason) = &outcome.blocked {
                let _ = writeln!(report, "\nBLOCKED: {reason}");
                continue;
            }
            section(&mut report, "Inner XML", &outcome.xml);
            section(
                &mut report,
                "Protected values, attachments, header",
                &outcome.model,
            );
            match &outcome.keepassxc {
                None => {
                    let _ = writeln!(
                        report,
                        "\nKeePassXC check: skipped, keepassxc-cli not found."
                    );
                }
                Some(Err(e)) => {
                    let _ = writeln!(report, "\nKeePassXC check: FAILED: {e}");
                }
                Some(Ok(findings)) => section(
                    &mut report,
                    "KeePassXC opens the saved file; its export compared",
                    findings,
                ),
            }
        }
    }

    let path = workspace().join("target/roundtrip/report.md");
    std::fs::create_dir_all(path.parent().expect("report directory"))
        .expect("create report directory");
    let report = summary + &report;
    std::fs::write(&path, &report).expect("write report");
    println!("{report}");

    assert!(
        failures == 0,
        "{failures} round-trip differences; see {}",
        path.display()
    );
}

/// The comparison itself must notice an element no reader knows about.
#[test]
fn comparison_reports_unknown_elements_and_attributes() {
    let entry = |extra: &str, attr: &str| {
        format!(
            "<KeePassFile><Meta/><Root><Group><UUID>g</UUID><Name>G</Name><Entry><UUID>e</UUID>\
             <String><Key>Title</Key><Value{attr}>T</Value></String>{extra}</Entry></Group></Root></KeePassFile>"
        )
    };
    let a =
        xmldiff::parse(entry("<VendorThing>x</VendorThing>", " Vendor=\"1\"").as_bytes()).unwrap();
    let b = xmldiff::parse(entry("", "").as_bytes()).unwrap();

    let findings = xmldiff::diff(&a, &b, &xmldiff::Options::default());
    let lost: Vec<&str> = findings
        .iter()
        .filter(|f| f.kind == Kind::Lost)
        .map(|f| f.path.as_str())
        .collect();
    assert_eq!(
        lost,
        [
            "Root/Group \"G\"/Entry \"T\"/String \"Title\"/Value/@Vendor",
            "Root/Group \"G\"/Entry \"T\"/VendorThing",
        ]
    );
}
