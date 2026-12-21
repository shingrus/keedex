//! A randomised test of merging the file on disk into the vault.
//!
//! Each seed builds a base database (groups, entries with history, attachments some of which are
//! shared, a one-time password entry, sometimes a recycle bin, a random history limit), writes it
//! to a file and opens it twice: side A and side B. Both sides then make random operations (edit,
//! add, delete and move entries, attachments of every kind, groups, history, the database name)
//! with a controlled clock: A works at even seconds and B at odd ones, and the seconds only ever
//! grow, so no two changes of one entry share a second. Then the file is saved by one side, saved
//! (and so merged) by the other, and picked up again by the first one (`merge_from_file` in one
//! run, `save` in the other); the whole thing is done twice, once with A saving first and once with
//! B first, from the same operations.
//!
//! What is checked after every run, from the public API only (plus a raw look at the saved files
//! for the pool of attachments and their protection flag):
//!
//! * no save or merge of two descendants of one file fails;
//! * convergence: A, B and the file hold the same content (groups with their tree, entries with
//!   fields, attachments, history), and so do the two runs, which saved in opposite orders;
//! * the tree is a tree and every entry has a group;
//! * an entry that nobody deleted is there; an entry that one side deleted and the other did not
//!   touch is gone; an entry that only one side touched is that side's version, one that nobody
//!   touched is the base's; every version that is there, current or history, has the content some
//!   side had for that version (the bytes of attachments among it);
//! * the pool of the saved files holds no unreferenced and no repeated item, and every attachment
//!   is still stored protected (the vault stores new data protected);
//! * merging the merged file again, a stored copy of the same content under other bytes, or a
//!   vault's own bytes changes nothing and reports nothing.
//!
//! The entries and groups are named by a field ("uid") and the notes of a group, so that the two
//! runs, whose ids are random, can be compared.
//!
//! **What is not compared exactly, and why** (everything else is). The rules of a merge unite two
//! histories, which has consequences that are by design and that the model has to know:
//!
//! * a history that a side cut by hand (clear, delete a version) comes back from a side that
//!   still has the versions, so a side that merges such a file is dirty and writes again;
//! * which group is the recycle bin is compared last, under its own name, because of a finding
//!   (see the report of the test): deleting the bin does not give the setting a new time.
//!
//! **What is compared exactly, and the tolerance that remains.** The times decide which version
//! of an entry is the entry; the sides know the version both started from (the base), and that
//! decides only how the loser is treated. No conflict is reported for an entry whose loser side
//! did not change it since the base when the winner is strictly newer (checked, with the loser
//! worked out from the two sides' own times and contents); every other difference is a conflict
//! (both sides changed the contents, or the newer side did not and the older did, as with a move
//! that bumped the time), and an entry whose contents both sides changed, with different times,
//! whose loser the winner's history does not hold, MUST be reported as one (checked the other
//! way round too). Every loser is protected from the limits of the merge that files it, a
//! conflict's and an ordinary reload's alike (the "protected" set below), except with a history
//! limit of 0 for an ordinary reload (when the winner's history holds the loser, the version of it
//! that stands for the loser is the one protected). Nothing a vault held is lost to a merge at any limit but 0:
//! a version that was filed is owed to the file, and the vault is dirty until a save has written it.
//! The side that saved first and picks the file up never finds a conflict. The histories are then the same
//! everywhere, limits or not, with these exceptions, which are all of the tolerance:
//!
//! * **An entry with a protected loser (the "both" entries).** The merge that files
//!   the loser does not trim it (so the file it writes holds it, over the limit if the limit
//!   leaves no room: with a limit of 0 versions nothing else is ever over, and nothing outside
//!   these entries; checked), and the side that picks the file up afterwards applies the limit
//!   as it would to any version. So for these entries the history of A or B is compared to the
//!   file's only as: the side's versions are among the file's, in order, and the file has at most
//!   one more (checked); the two orders are not compared for their history (the file that ends
//!   up is the one that was written last, by the merging side or by the one that picked up);
//!   and a merge of a copy may trim the loser the side still holds, or give back versions that
//!   the side dropped to make room, which is a change reported as such (checked: nothing else
//!   changes, and a merge that does not move such a history reports nothing and leaves the vault
//!   as it is).
//! * **With a limit on the history, an entry that both sides touched in any way** (an edit put
//!   back, a move, a history cut by hand): the side that merges first trims the union of two
//!   histories to the limit, and the other side, which still holds a version that was trimmed,
//!   brings it back when it picks the file up and the version fits again; and the versions that
//!   a side cut by hand come back from the side that still has them. The histories of these
//!   entries are compared neither between the two orders, nor between a side and the file, and
//!   a merge of a copy may change them (the versions are still checked to be ones a side had).
//! * **With a limit on the history, the history of an entry that only one side changed:** the
//!   changed side's own versions need only be among the file's (its history may be trimmed by
//!   the limit when it is united with the other side's, which are the base's), and the others
//!   must be the base's.
//!
//! `KEEDEX_FUZZ_NO_GROUP_DELETE=1` leaves out the operations that delete groups: another finding
//! (a group that one side deleted while the other moved an entry into it) fails many seeds and
//! hides what else there is.
//!
//! The second test of the file, `an_older_copy_of_the_file_loses_nothing_for_every_seed`, adds a
//! third kind of writer that drops an older copy of the file on the path without merging; see
//! "older copies of the file" below for what it checks.
//!
//! A failing seed is printed with the log of its operations and reproduces alone:
//! `KEEDEX_FUZZ_START=<seed> KEEDEX_FUZZ_SEEDS=1`. `KEEDEX_FUZZ_SEEDS` (default 60),
//! `KEEDEX_FUZZ_START` (default 0) and `KEEDEX_FUZZ_STEPS` (the most operations a side makes,
//! default 12) choose the run. Nothing under `samples/` is changed: one sample is only read, for
//! the cheap key derivation of its file.

mod common;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use vault::{
    Credentials, Deletion, EntryChanges, EntryId, FieldRef, Filter, GroupChanges, GroupId,
    GroupNode, HistoryLimits, NewEntry, NewField, NewGroup, SaveOutcome, Vault,
};

const BASE_T: i64 = 1000;
const OPS_T: i64 = 2000;
const SAVE_T: i64 = 50_000;
/// The custom fields the operations use, which snapshots look at (history versions cannot list
/// theirs).
const CUSTOM: [&str; 4] = ["uid", "f1", "f2", "otp"];
const NAMES: [&str; 5] = ["a", "b", "c", "A", "d.txt"];

fn creds() -> Credentials {
    Credentials::password("merge-model-test")
}

/// The bytes of an empty database with the key derivation of a sample (cheap), made once.
fn template() -> &'static [u8] {
    static TEMPLATE: OnceLock<Vec<u8>> = OnceLock::new();
    TEMPLATE.get_or_init(|| {
        let sample = common::samples().join("keepass2/keepassrs-kdbx41-aes.kdbx");
        let cheap = kdbx::open(&fs::read(&sample).unwrap(), &common::credentials(&sample)).unwrap();
        // Written at second 100, so that its own times (the recycle bin's among them) are older
        // than anything a seed does.
        kdbx::set_test_clock(Some(100));
        let mut db = kdbx::new_database("MergeModel");
        db.config.kdf_config = cheap.config.kdf_config.clone();
        let bytes = kdbx::save(&db, &creds()).unwrap();
        kdbx::set_test_clock(None);
        bytes
    })
}

struct Rng(u64);

impl Rng {
    /// splitmix64
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

fn contents() -> Vec<Vec<u8>> {
    vec![
        b"".to_vec(),
        b"1".to_vec(),
        b"2".to_vec(),
        b"12".to_vec(),
        vec![3u8; 1500],
        vec![4u8; 1500],
        vec![5u8; 3000],
    ]
}

fn short(data: &[u8]) -> String {
    if data.len() <= 4 {
        format!("{:?}", String::from_utf8_lossy(data))
    } else {
        format!("[{}x{}]", data[0], data.len())
    }
}

// ---- failures ---------------------------------------------------------------------------------

/// A failed check: its class (the first word of the message, for the summary), the seed, the
/// order and the log of what was done.
struct Run {
    seed: u64,
    order: &'static str,
    log: Vec<String>,
}

impl Run {
    fn fail(&self, class: &str, message: &str) -> ! {
        panic!(
            "[{class}] seed {} ({}): {message}\nlog:\n{}",
            self.seed,
            self.order,
            self.log.join("\n")
        );
    }
}

// ---- snapshots --------------------------------------------------------------------------------

type Atts = Vec<(String, Vec<u8>)>;

/// What an entry holds in one version, current or old.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Content {
    title: String,
    user: String,
    url: String,
    notes: String,
    password: String,
    custom: Vec<(String, Option<String>)>,
    atts: Atts,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EntrySnap {
    group: String,
    modified: Option<i64>,
    content: Content,
    history: Vec<(Option<i64>, Content)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GroupSnap {
    parent: Option<String>,
    name: String,
    notes: String,
    is_bin: bool,
}

/// The content of a vault, by name: entries by their "uid" field, groups by their notes (a group
/// nobody named, a recycle bin that a side made, by the second it was created at).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Snapshot {
    database_name: String,
    recycle_bin_enabled: bool,
    groups: BTreeMap<String, GroupSnap>,
    entries: BTreeMap<String, EntrySnap>,
}

fn secret(r: vault::Result<vault::Secret>) -> Result<Option<String>, String> {
    match r {
        Ok(s) => Ok(Some(s.expose().to_owned())),
        Err(vault::Error::FieldNotFound) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// The current content of an entry.
fn content_now(vault: &Vault, id: EntryId) -> Result<(Option<i64>, GroupId, Content), String> {
    let view = vault.entry(id).map_err(|e| format!("entry {id}: {e}"))?;
    let mut atts = Atts::new();
    for info in &view.attachments {
        let data = vault
            .attachment(id, &info.name)
            .map_err(|e| format!("attachment {:?} of {id}: {e}", info.name))?;
        if data.len() != info.size {
            return Err(format!("size of {:?} of {id}", info.name));
        }
        atts.push((info.name.clone(), data.expose().to_vec()));
    }
    let field = |f: FieldRef| -> Result<String, String> {
        Ok(secret(vault.reveal(id, &f))?.unwrap_or_default())
    };
    let mut custom = Vec::new();
    for name in CUSTOM {
        custom.push((
            name.to_owned(),
            secret(vault.reveal(id, &FieldRef::Custom(name.to_owned())))?,
        ));
    }
    Ok((
        view.summary.modified,
        view.summary.group,
        Content {
            title: field(FieldRef::Title)?,
            user: field(FieldRef::UserName)?,
            url: field(FieldRef::Url)?,
            notes: field(FieldRef::Notes)?,
            password: field(FieldRef::Password)?,
            custom,
            atts,
        },
    ))
}

/// The old versions of an entry, oldest first.
fn history_of(vault: &Vault, id: EntryId) -> Result<Vec<(Option<i64>, Content)>, String> {
    let view = vault.entry(id).map_err(|e| format!("entry {id}: {e}"))?;
    let mut out = Vec::new();
    for version in &view.history {
        let mut atts = Atts::new();
        for info in &version.attachments {
            let data = vault
                .history_attachment(id, version.handle(), &info.name)
                .map_err(|e| {
                    format!(
                        "history attachment {:?} of {id} at {}: {e}",
                        info.name, version.index
                    )
                })?;
            if data.len() != info.size {
                return Err(format!("size of history {:?} of {id}", info.name));
            }
            atts.push((info.name.clone(), data.expose().to_vec()));
        }
        let field = |f: FieldRef| -> Result<String, String> {
            Ok(secret(vault.reveal_history(id, version.index, &f))?.unwrap_or_default())
        };
        let mut custom = Vec::new();
        for name in CUSTOM {
            custom.push((
                name.to_owned(),
                secret(vault.reveal_history(
                    id,
                    version.index,
                    &FieldRef::Custom(name.to_owned()),
                ))?,
            ));
        }
        out.push((
            version.modified,
            Content {
                title: version.title.clone(),
                user: field(FieldRef::UserName)?,
                url: field(FieldRef::Url)?,
                notes: field(FieldRef::Notes)?,
                password: field(FieldRef::Password)?,
                custom,
                atts,
            },
        ));
    }
    Ok(out)
}

fn uid_of(content: &Content) -> Option<&str> {
    content
        .custom
        .iter()
        .find(|(name, _)| name == "uid")
        .and_then(|(_, value)| value.as_deref())
}

/// The names of the entries that a merge reported as conflicts.
fn conflict_uids(vault: &Vault, summary: Option<&vault::MergeSummary>) -> BTreeSet<String> {
    summary
        .into_iter()
        .flat_map(|summary| summary.conflicts.iter())
        .filter_map(|id| content_now(vault, *id).ok())
        .filter_map(|(_, _, content)| uid_of(&content).map(str::to_owned))
        .collect()
}

fn walk_groups(node: &GroupNode, out: &mut Vec<GroupId>) {
    out.push(node.id);
    for child in &node.children {
        walk_groups(child, out);
    }
}

fn group_ids(vault: &Vault) -> Vec<GroupId> {
    let mut out = Vec::new();
    walk_groups(&vault.groups().root, &mut out);
    out
}

fn entry_ids(vault: &Vault) -> Vec<EntryId> {
    let root = vault.groups().root.id;
    vault
        .entries(Filter::InGroupDeep(root))
        .iter()
        .map(|e| e.id)
        .collect()
}

impl Snapshot {
    /// Read everything through the public API, and check on the way that the groups are a tree and
    /// that every entry has a group.
    fn of(vault: &Vault) -> Result<Snapshot, String> {
        let tree = vault.groups();
        let mut ids = Vec::new();
        walk_groups(&tree.root, &mut ids);
        let unique: HashSet<GroupId> = ids.iter().copied().collect();
        if unique.len() != ids.len() {
            return Err("a group is in the tree twice".into());
        }
        let mut labels: BTreeMap<GroupId, String> = BTreeMap::new();
        let mut groups = BTreeMap::new();
        let mut counted = 0usize;
        fn visit(
            vault: &Vault,
            node: &GroupNode,
            parent: Option<&str>,
            labels: &mut BTreeMap<GroupId, String>,
            groups: &mut BTreeMap<String, GroupSnap>,
            counted: &mut usize,
        ) -> Result<(), String> {
            let view = vault.group(node.id).map_err(|e| e.to_string())?;
            let label = if parent.is_none() {
                "root".to_owned()
            } else if !view.notes.is_empty() {
                view.notes.clone()
            } else {
                format!("anon@{:?}", view.times.created)
            };
            if view.parent.is_some() != parent.is_some() {
                return Err(format!(
                    "group {label}: parent {:?} but tree says {parent:?}",
                    view.parent
                ));
            }
            if groups
                .insert(
                    label.clone(),
                    GroupSnap {
                        parent: parent.map(str::to_owned),
                        name: view.name.clone(),
                        notes: view.notes.clone(),
                        is_bin: node.is_recycle_bin,
                    },
                )
                .is_some()
            {
                return Err(format!("two groups are called {label}"));
            }
            labels.insert(node.id, label.clone());
            *counted += usize::try_from(node.entry_count).unwrap();
            for child in &node.children {
                visit(vault, child, Some(&label), labels, groups, counted)?;
            }
            Ok(())
        }
        visit(
            vault,
            &tree.root,
            None,
            &mut labels,
            &mut groups,
            &mut counted,
        )?;

        let mut entries = BTreeMap::new();
        let all = entry_ids(vault);
        if counted != all.len() || usize::try_from(tree.root.total_count).unwrap() != all.len() {
            return Err(format!(
                "the tree counts {counted} / {} entries, the entries are {}",
                tree.root.total_count,
                all.len()
            ));
        }
        for id in all {
            let (modified, group, content) = content_now(vault, id)?;
            let history = history_of(vault, id)?;
            let uid = uid_of(&content)
                .ok_or_else(|| format!("entry {id} has no uid"))?
                .to_owned();
            let group = labels
                .get(&group)
                .ok_or_else(|| format!("entry {uid} is in a group that is not in the tree"))?
                .clone();
            if entries
                .insert(
                    uid.clone(),
                    EntrySnap {
                        group,
                        modified,
                        content,
                        history,
                    },
                )
                .is_some()
            {
                return Err(format!("two entries are called {uid}"));
            }
        }
        Ok(Snapshot {
            database_name: vault.database_name(),
            recycle_bin_enabled: vault.recycle_bin_enabled(),
            groups,
            entries,
        })
    }

    /// Without which group is the recycle bin (the metadata's setting, which has its own check).
    fn without_bin(&self) -> Snapshot {
        let mut copy = self.clone();
        for group in copy.groups.values_mut() {
            group.is_bin = false;
        }
        copy
    }

    /// Without the history of the entries named.
    fn without_history_of(&self, uids: &BTreeSet<String>) -> Snapshot {
        let mut copy = self.clone();
        for (uid, entry) in copy.entries.iter_mut() {
            if uids.contains(uid) {
                entry.history.clear();
            }
        }
        copy
    }

    /// What differs, for a message.
    fn diff(&self, other: &Snapshot) -> String {
        let mut out = Vec::new();
        if self.database_name != other.database_name {
            out.push(format!(
                "database name {:?} / {:?}",
                self.database_name, other.database_name
            ));
        }
        if self.recycle_bin_enabled != other.recycle_bin_enabled {
            out.push("recycle bin enabled differs".to_owned());
        }
        for key in self
            .groups
            .keys()
            .chain(other.groups.keys())
            .collect::<BTreeSet<_>>()
        {
            if self.groups.get(key) != other.groups.get(key) {
                out.push(format!(
                    "group {key}: {:?} / {:?}",
                    self.groups.get(key),
                    other.groups.get(key)
                ));
            }
        }
        for key in self
            .entries
            .keys()
            .chain(other.entries.keys())
            .collect::<BTreeSet<_>>()
        {
            let (a, b) = (self.entries.get(key), other.entries.get(key));
            if a == b {
                continue;
            }
            match (a, b) {
                (Some(a), Some(b)) => {
                    let mut parts = Vec::new();
                    if a.group != b.group {
                        parts.push(format!("group {} / {}", a.group, b.group));
                    }
                    if a.modified != b.modified {
                        parts.push(format!("modified {:?} / {:?}", a.modified, b.modified));
                    }
                    if a.content != b.content {
                        parts.push(format!(
                            "content {:?} / {:?}",
                            show(&a.content),
                            show(&b.content)
                        ));
                    }
                    if a.history != b.history {
                        parts.push(format!(
                            "history {:?} / {:?}",
                            a.history
                                .iter()
                                .map(|(m, c)| format!("{m:?}:{}", show(c)))
                                .collect::<Vec<_>>(),
                            b.history
                                .iter()
                                .map(|(m, c)| format!("{m:?}:{}", show(c)))
                                .collect::<Vec<_>>()
                        ));
                    }
                    out.push(format!("entry {key}: {}", parts.join("; ")));
                }
                (Some(_), None) => out.push(format!("entry {key} only in the first")),
                (None, Some(_)) => out.push(format!("entry {key} only in the second")),
                (None, None) => {}
            }
        }
        out.join("\n  ")
    }
}

fn show(c: &Content) -> String {
    let customs: Vec<String> = c
        .custom
        .iter()
        .filter_map(|(n, v)| v.as_ref().map(|v| format!("{n}={v}")))
        .collect();
    let atts: Vec<String> = c
        .atts
        .iter()
        .map(|(n, d)| format!("{n}={}", short(d)))
        .collect();
    format!(
        "title={} user={} url={} notes={} pw={} [{}] att[{}]",
        c.title,
        c.user,
        c.url,
        c.notes,
        c.password,
        customs.join(","),
        atts.join(",")
    )
}

// ---- the files --------------------------------------------------------------------------------

struct TempDir(PathBuf);

impl TempDir {
    fn new(seed: u64) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "keedex-merge-model-{}-{seed}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Of a saved file: how many pool items nothing refers to, how many repeat another's content, and
/// how many are not protected.
fn raw_pool(bytes: &[u8]) -> Result<(usize, usize, usize), String> {
    let db = kdbx::open(bytes, &creds()).map_err(|e| format!("the file does not open: {e}"))?;
    let mut used = HashSet::new();
    for entry in db.iter_all_entries() {
        for (_, attachment) in entry.attachments_named() {
            used.insert(attachment.id());
        }
        if let Some(history) = &entry.history {
            for i in 0..history.get_entries().len() {
                for (_, attachment) in entry.historical(i).unwrap().attachments_named() {
                    used.insert(attachment.id());
                }
            }
        }
    }
    let mut unreferenced = 0;
    let mut seen = HashSet::new();
    let mut duplicates = 0;
    let mut unprotected = 0;
    for attachment in db.iter_all_attachments() {
        if !used.contains(&attachment.id()) {
            unreferenced += 1;
        }
        if !attachment.data.is_protected() {
            unprotected += 1;
        }
        if !seen.insert((
            attachment.data.is_protected(),
            attachment.data.get().clone(),
        )) {
            duplicates += 1;
        }
    }
    Ok((unreferenced, duplicates, unprotected))
}

// ---- the base ---------------------------------------------------------------------------------

/// The base file and the names of what is in it, in a fixed order.
struct Base {
    bytes: Vec<u8>,
    entries: Vec<(String, EntryId)>,
    groups: Vec<(String, GroupId)>,
    limits: HistoryLimits,
}

fn build_base(rng: &mut Rng, data: &[Vec<u8>]) -> Base {
    let mut t = BASE_T;
    let mut tick = || {
        t += 1;
        kdbx::set_test_clock(Some(t));
    };
    tick();
    let mut v = Vault::from_bytes(template(), &creds()).unwrap();
    let limits = HistoryLimits::new(
        *rng.pick(&[None, None, Some(0u32), Some(1), Some(2), Some(4)]),
        *rng.pick(&[
            None,
            None,
            None,
            Some(0u64),
            Some(200),
            Some(2000),
            Some(4000),
        ]),
    );
    v.set_history_limits(limits);
    let root = v.groups().root.id;
    let mut groups = vec![("root".to_owned(), root)];
    let new_group = |v: &mut Vault, tick: &mut dyn FnMut(), parent: GroupId, label: &str| {
        tick();
        let id = v
            .add_group(
                parent,
                NewGroup::new(format!("name-{label}")).with_notes(label),
            )
            .unwrap();
        (label.to_owned(), id)
    };
    let g1 = new_group(&mut v, &mut tick, root, "g1");
    let g2 = new_group(&mut v, &mut tick, root, "g2");
    let g11 = new_group(&mut v, &mut tick, g1.1, "g11");
    let (g1, g2, g11) = (g1.1, g2.1, g11.1);
    groups.push(("g1".into(), g1));
    groups.push(("g2".into(), g2));
    groups.push(("g11".into(), g11));

    let mut entries: Vec<(String, EntryId)> = Vec::new();
    let mut mk = |v: &mut Vault, tick: &mut dyn FnMut(), group: GroupId, uid: &str, otp: bool| {
        tick();
        let mut new = NewEntry::new(format!("title-{uid}"))
            .with_user_name("user")
            .with_password(format!("pw-{uid}"))
            .with_field(NewField::new("uid", uid, false));
        if otp {
            new = new.with_totp("JBSWY3DPEHPK3PXP");
        }
        let id = v.add_entry(group, new).unwrap();
        entries.push((uid.to_owned(), id));
        id
    };
    let e0 = mk(&mut v, &mut tick, root, "e0", false);
    let e1 = mk(&mut v, &mut tick, g1, "e1", false);
    let e2 = mk(&mut v, &mut tick, g11, "e2", true);
    let e3 = mk(&mut v, &mut tick, g2, "e3", false);
    let e4 = mk(&mut v, &mut tick, g2, "e4", false);
    let e5 = mk(&mut v, &mut tick, g1, "e5", false);
    // The same bytes under two entries: one pool item.
    tick();
    v.add_attachment(e0, "a", &data[4]).unwrap();
    tick();
    v.add_attachment(e1, "a", &data[4]).unwrap();
    tick();
    v.add_attachment(e1, "b", &data[1]).unwrap();
    tick();
    v.add_attachment(e4, "c", &data[2]).unwrap();
    tick();
    v.replace_attachment(e4, "c", &data[5]).unwrap();
    tick();
    v.add_attachment(e5, "x", &data[4]).unwrap();
    // some history
    for (e, n) in [(e3, 3), (e2, 2), (e5, 1), (e0, 1)] {
        for k in 0..n {
            tick();
            let changes = EntryChanges::new().with_title(format!("title-{k}-{}", e));
            v.update_entry(e, changes).unwrap();
        }
    }
    // sometimes a recycle bin to start with, holding an entry
    if rng.below(2) == 0 {
        let e6 = mk(&mut v, &mut tick, root, "e6", false);
        tick();
        v.add_attachment(e6, "a", &data[4]).unwrap();
        tick();
        assert_eq!(v.delete_entry(e6).unwrap(), Deletion::Recycled);
        let bin = v.recycle_bin().unwrap();
        tick();
        v.update_group(bin, GroupChanges::new().with_notes("bin0"))
            .unwrap();
        groups.push(("bin0".into(), bin));
    }
    kdbx::set_test_clock(Some(BASE_T + 900));
    let bytes = v.to_bytes().unwrap();
    kdbx::set_test_clock(None);
    Base {
        bytes,
        entries,
        groups,
        limits,
    }
}

// ---- one side ---------------------------------------------------------------------------------

struct Side {
    tag: char,
    vault: Vault,
    entries: Vec<(String, EntryId)>,
    groups: Vec<(String, GroupId)>,
    counter: u32,
}

/// What the whole run knows: the names of what existed and was deleted, who touched what, and every
/// content an entry had at a second.
#[derive(Default)]
struct Model {
    ever_entries: BTreeSet<String>,
    ever_groups: BTreeSet<String>,
    deleted_entries: [BTreeSet<String>; 2],
    deleted_groups: [BTreeSet<String>; 2],
    /// The entries a side changed (set when its operations are done).
    touched: [BTreeSet<String>; 2],
    /// The entries whose contents a side changed (what the vault calls a change of an entry: not
    /// a move, not a cut history), compared with the base's: an entry put back to what the base
    /// had is not in it.
    content_changed: [BTreeSet<String>; 2],
    /// Entries whose history a side cut by hand (clear or delete): a merge unites the histories
    /// and so brings those versions back from the side that still has them.
    history_cut: [BTreeSet<String>; 2],
    seen: BTreeMap<(String, Option<i64>), Vec<Content>>,
    uids: BTreeMap<EntryId, String>,
}

impl Model {
    fn note(&mut self, uid: &str, modified: Option<i64>, content: Content) {
        let slot = self.seen.entry((uid.to_owned(), modified)).or_default();
        if !slot.contains(&content) {
            slot.push(content);
        }
    }
}

fn record(model: &mut Model, vault: &Vault, uid: &str, id: EntryId) -> Result<(), String> {
    if vault.entry(id).is_err() {
        return Ok(());
    }
    let (modified, _, content) = content_now(vault, id)?;
    model.note(uid, modified, content);
    Ok(())
}

/// One random operation of side `s` at second `t`. Returns what it was.
fn operate(
    sides: &mut [Side; 2],
    s: usize,
    model: &mut Model,
    rng: &mut Rng,
    t: i64,
    data: &[Vec<u8>],
) -> Result<String, String> {
    let side = &mut sides[s];
    let op = rng.below(100);
    let name = *rng.pick(&NAMES);
    let d = rng.pick(data).clone();
    let picked = if side.entries.is_empty() {
        None
    } else {
        Some(side.entries[rng.below(side.entries.len())].clone())
    };
    let (guid, gid) = side.groups[rng.below(side.groups.len())].clone();
    let (guid2, gid2) = side.groups[rng.below(side.groups.len())].clone();
    let mut target: Option<(String, EntryId)> = None;
    let mut created: Option<(String, EntryId)> = None;
    let desc: String;
    let v = &mut side.vault;
    // Operations on an entry need one.
    let op = if picked.is_some() || matches!(op, 0..=9 | 82..=99) {
        op
    } else {
        0
    };
    let (uid, id) = picked.unwrap_or_else(|| (String::new(), EntryId::from(uuid::Uuid::nil())));
    match op {
        0..=9 | 98..=99 => {
            let new_uid = format!("{}{}", side.tag, side.counter);
            side.counter += 1;
            let mut new = NewEntry::new(format!("T{t}"))
                .with_user_name("user")
                .with_password(format!("P{t}"))
                .with_field(NewField::new("uid", new_uid.clone(), false));
            if op >= 98 {
                new = new.with_totp("JBSWY3DPEHPK3PXP");
            }
            let r = v.add_entry(gid, new);
            desc = format!("add_entry({new_uid} in {guid}) -> {}", r.is_ok());
            if let Ok(new_id) = r {
                side.entries.push((new_uid.clone(), new_id));
                model.ever_entries.insert(new_uid.clone());
                model.uids.insert(new_id, new_uid.clone());
                created = Some((new_uid.clone(), new_id));
            }
        }
        10..=21 => {
            let mut changes = EntryChanges::new();
            let what = rng.below(5);
            changes = match what {
                0 => changes.with_title(format!("T{t}")),
                1 => changes.with_user_name(format!("U{t}")),
                2 => changes.with_url(format!("https://{t}.example")),
                3 => changes.with_notes(format!("N{t}")),
                _ => changes.with_password(format!("P{t}")),
            };
            let r = v.update_entry(id, changes);
            desc = format!("update_entry({uid}, field {what}) -> {r:?}");
            target = Some((uid, id));
        }
        22..=27 => {
            let field = if rng.below(2) == 0 { "f1" } else { "f2" };
            let protected = rng.below(2) == 0;
            let r = v.update_entry(
                id,
                EntryChanges::new().set_field(NewField::new(field, format!("V{t}"), protected)),
            );
            desc = format!("set_field({uid}, {field}, protected {protected}) -> {r:?}");
            target = Some((uid, id));
        }
        28..=29 => {
            let field = if rng.below(2) == 0 { "f1" } else { "f2" };
            let r = v.update_entry(id, EntryChanges::new().remove_field(field));
            desc = format!("remove_field({uid}, {field}) -> {}", r.is_ok());
            target = Some((uid, id));
        }
        30..=39 => {
            let r = v.add_attachment(id, name, &d);
            desc = format!("add_attachment({uid}, {name}, {}) -> {r:?}", short(&d));
            target = Some((uid, id));
        }
        40..=47 => {
            let r = v.replace_attachment(id, name, &d);
            desc = format!("replace_attachment({uid}, {name}, {}) -> {r:?}", short(&d));
            target = Some((uid, id));
        }
        48..=51 => {
            let to = *rng.pick(&NAMES);
            let r = v.rename_attachment(id, name, to);
            desc = format!("rename_attachment({uid}, {name}, {to}) -> {r:?}");
            target = Some((uid, id));
        }
        52..=57 => {
            let r = v.remove_attachment(id, name);
            desc = format!("remove_attachment({uid}, {name}) -> {r:?}");
            target = Some((uid, id));
        }
        58..=65 => {
            let r = v.move_entry(id, gid);
            desc = format!("move_entry({uid}, {guid}) -> {r:?}");
            target = Some((uid, id));
        }
        66..=70 => {
            let r = v.delete_entry(id);
            desc = format!("delete_entry({uid}) -> {r:?}");
            target = Some((uid, id));
        }
        71..=72 => {
            let r = v.delete_entry_permanently(id);
            desc = format!("delete_entry_permanently({uid}) -> {r:?}");
            target = Some((uid, id));
        }
        73..=75 => {
            let r = v.clear_history(id);
            desc = format!("clear_history({uid}) -> {r:?}");
            model.history_cut[s].insert(uid.clone());
            target = Some((uid, id));
        }
        76..=79 => {
            let view = v.entry(id).map_err(|e| e.to_string())?;
            if view.history.is_empty() {
                desc = format!("restore_history({uid}) skipped");
            } else {
                let k = rng.below(view.history.len());
                let r = v.restore_history(id, view.history[k].handle());
                desc = format!("restore_history({uid}, {k}) -> {r:?}");
            }
            target = Some((uid, id));
        }
        80..=81 => {
            let view = v.entry(id).map_err(|e| e.to_string())?;
            if view.history.is_empty() {
                desc = format!("delete_history({uid}) skipped");
            } else {
                let k = rng.below(view.history.len());
                let r = v.delete_history(id, view.history[k].handle());
                desc = format!("delete_history({uid}, {k}) -> {r:?}");
            }
            model.history_cut[s].insert(uid.clone());
            target = Some((uid, id));
        }
        82..=85 => {
            let label = format!("g{}{}", side.tag, side.counter);
            side.counter += 1;
            let r = v.add_group(
                gid,
                NewGroup::new(format!("G{t}")).with_notes(label.clone()),
            );
            desc = format!("add_group({label} in {guid}) -> {}", r.is_ok());
            if let Ok(new_id) = r {
                side.groups.push((label.clone(), new_id));
                model.ever_groups.insert(label);
            }
        }
        86..=88 => {
            let r = v.update_group(gid, GroupChanges::new().with_name(format!("R{t}")));
            desc = format!("rename_group({guid}) -> {r:?}");
        }
        89..=91 => {
            let r = v.move_group(gid, gid2);
            desc = format!("move_group({guid}, {guid2}) -> {r:?}");
        }
        92..=94 if !group_deletes() => {
            desc = "group deletion skipped".to_owned();
        }
        92..=93 => {
            let r = v.delete_group(gid);
            desc = format!("delete_group({guid}) -> {r:?}");
        }
        94 => {
            let r = v.delete_group_permanently(gid);
            desc = format!("delete_group_permanently({guid}) -> {r:?}");
        }
        95 => {
            let n = v.empty_recycle_bin();
            desc = format!("empty_recycle_bin -> {n}");
        }
        96 => {
            let r = v.rename_database(&format!("DB{t}"));
            desc = format!("rename_database -> {r:?}");
        }
        _ => {
            let on = rng.below(2) == 0;
            let r = v.set_recycle_bin_enabled(on);
            desc = format!("set_recycle_bin_enabled({on}) -> {r}");
        }
    }
    // What is gone.
    let alive: BTreeSet<EntryId> = entry_ids(&side.vault).into_iter().collect();
    for (uid, id) in &side.entries {
        if !alive.contains(id) {
            model.deleted_entries[s].insert(uid.clone());
        }
    }
    side.entries.retain(|(_, id)| alive.contains(id));
    let alive: BTreeSet<GroupId> = group_ids(&side.vault).into_iter().collect();
    for (label, id) in &side.groups {
        if !alive.contains(id) {
            model.deleted_groups[s].insert(label.clone());
        }
    }
    side.groups.retain(|(_, id)| alive.contains(id));
    // What the entry is now.
    for (uid, id) in target.into_iter().chain(created) {
        record(model, &side.vault, &uid, id)?;
    }
    Ok(format!("{}@{t}: {desc}", side.tag))
}

// ---- one order --------------------------------------------------------------------------------

fn expect<T>(run: &Run, class: &str, what: &str, r: vault::Result<T>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => run.fail(class, &format!("{what}: {e}")),
    }
}

/// Run the operations, then the saves, in the order given: `first` saves, the other one saves and
/// merges, and `first` picks that up (by `merge_from_file` or by `save`). Checks all there is and
/// returns what the file holds at the end.
fn run_order(
    seed: u64,
    first: usize,
    base: &Base,
    base_snap: &Snapshot,
    mut rng: Rng,
    max_ops: usize,
    data: &[Vec<u8>],
) -> (Snapshot, Vec<String>, BTreeSet<String>) {
    let order = if first == 0 {
        "A saves first"
    } else {
        "B saves first"
    };
    let mut run = Run {
        seed,
        order,
        log: vec![format!("limits {:?}", base.limits)],
    };
    let dir = TempDir::new(seed);
    let path = dir.0.join("db.kdbx");
    fs::write(&path, &base.bytes).unwrap();
    let open = |tag: char| Side {
        tag,
        vault: expect(&run, "setup", "open", Vault::open(&path, &creds())),
        entries: base.entries.clone(),
        groups: base.groups.clone(),
        counter: 0,
    };
    let mut sides = [open('A'), open('B')];
    let mut model = Model::default();
    for (uid, id) in &base.entries {
        model.ever_entries.insert(uid.clone());
        model.uids.insert(*id, uid.clone());
    }
    for (label, _) in &base.groups {
        model.ever_groups.insert(label.clone());
    }
    for (uid, e) in &base_snap.entries {
        model.note(uid, e.modified, e.content.clone());
        for (m, c) in &e.history {
            model.note(uid, *m, c.clone());
        }
    }

    // the operations of both sides in a random order; the seconds only grow, A at even ones, B at
    // odd ones
    let (count_a, count_b) = (rng.below(max_ops + 1), rng.below(max_ops + 1));
    let mut who: Vec<usize> = std::iter::repeat_n(0, count_a)
        .chain(std::iter::repeat_n(1, count_b))
        .collect();
    for i in (1..who.len()).rev() {
        let j = rng.below(i + 1);
        who.swap(i, j);
    }
    for (k, s) in who.iter().enumerate() {
        let t = OPS_T + 2 * i64::try_from(k).unwrap() + i64::try_from(*s).unwrap();
        kdbx::set_test_clock(Some(t));
        match operate(&mut sides, *s, &mut model, &mut rng, t, data) {
            Ok(line) => run.log.push(line),
            Err(e) => run.fail("operation", &e),
        }
    }
    kdbx::set_test_clock(Some(SAVE_T));

    let snap = |vault: &Vault, run: &Run| match Snapshot::of(vault) {
        Ok(s) => s,
        Err(e) => run.fail("snapshot", &e),
    };
    let snap_own = [snap(&sides[0].vault, &run), snap(&sides[1].vault, &run)];
    // What a side changed is what differs from the base in its own snapshot (an operation that
    // was refused, or changed nothing, is no change).
    for (side, own) in snap_own.iter().enumerate() {
        model.touched[side] = base_snap
            .entries
            .keys()
            .chain(own.entries.keys())
            .filter(|uid| base_snap.entries.get(*uid) != own.entries.get(*uid))
            .cloned()
            .collect();
    }
    for (side, own) in snap_own.iter().enumerate() {
        model.content_changed[side] = base_snap
            .entries
            .keys()
            .chain(own.entries.keys())
            .filter(|uid| {
                base_snap.entries.get(*uid).map(|e| &e.content)
                    != own.entries.get(*uid).map(|e| &e.content)
            })
            .cloned()
            .collect();
    }
    // The entries whose two current versions differ: the times say which side wins (the newer one;
    // when they are equal the destination's stays). The loser is filed, and protected from the
    // limits of that merge, in every case but one: an ordinary reload (rule B1: its side did not
    // change the entry since the base and the winner is strictly newer) is no conflict, and its
    // loser is protected too (the version of the winner's history that holds it, if there is one)
    // unless the history limit is 0. `plain_update` is the set of the ordinary reloads (no conflict may be
    // reported for them), `protected_loser` the set of the entries with a protected loser.
    let mut plain_update: BTreeSet<String> = BTreeSet::new();
    let mut protected_loser: BTreeSet<String> = BTreeSet::new();
    for (uid, a) in &snap_own[0].entries {
        let Some(b) = snap_own[1].entries.get(uid) else {
            continue;
        };
        if a.content == b.content {
            continue;
        }
        let loser_side = match a.modified.cmp(&b.modified) {
            std::cmp::Ordering::Less => Some(0),
            std::cmp::Ordering::Greater => Some(1),
            std::cmp::Ordering::Equal => None,
        };
        match loser_side {
            Some(x) if !model.content_changed[x].contains(uid) => {
                plain_update.insert(uid.clone());
                // (the loser is protected, or the version of the winner's history that holds it)
                if base.limits.max_items != Some(0) {
                    protected_loser.insert(uid.clone());
                }
            }
            _ => {
                protected_loser.insert(uid.clone());
            }
        }
    }
    let dirty_own = [sides[0].vault.is_dirty(), sides[1].vault.is_dirty()];
    run.log.push(format!(
        "before the saves: dirty {dirty_own:?}, A has {} entries, B has {}",
        snap_own[0].entries.len(),
        snap_own[1].entries.len()
    ));

    // the saves
    let second = 1 - first;
    let outcome_first = expect(&run, "save", "the first save", sides[first].vault.save());
    run.log.push(format!("first save -> {outcome_first:?}"));
    if outcome_first
        != if dirty_own[first] {
            SaveOutcome::Saved
        } else {
            SaveOutcome::NothingToSave
        }
    {
        run.fail(
            "save",
            &format!(
                "the first save gave {outcome_first:?}, dirty {}",
                dirty_own[first]
            ),
        );
    }
    let file_first = fs::read(&path).unwrap();
    kdbx::set_test_clock(Some(SAVE_T + 1));
    let outcome_second = expect(
        &run,
        "save",
        "the second save (merging)",
        sides[second].vault.save(),
    );
    let merged = sides[second].vault.last_merge().cloned();
    run.log.push(format!(
        "second save -> {outcome_second:?}, merged {merged:?}"
    ));
    let file_second = fs::read(&path).unwrap();
    if merged.is_some() != dirty_own[first] {
        run.fail(
            "last-merge",
            &format!(
                "the second save merged {merged:?} though the first side {} written",
                if dirty_own[first] { "had" } else { "had not" }
            ),
        );
    }
    // A conflict is an entry whose two versions differ and that is not an ordinary reload: no
    // conflict is reported for an entry whose loser side did not change it since the base and
    // whose winner is newer (the times decide the winner, the base only the loser's treatment).
    if let Some(summary) = &merged {
        for id in &summary.conflicts {
            let Some(uid) = model.uids.get(id) else {
                run.fail(
                    "conflict",
                    &format!("a conflict on {id}, an entry nobody made"),
                );
            };
            if plain_update.contains(uid) {
                run.fail(
                    "conflict",
                    &format!(
                        "{uid} is a conflict, but the loser's side did not change it and the winner is newer (A modified {:?}, changed {}; B modified {:?}, changed {})",
                        snap_own[0].entries.get(uid).map(|e| e.modified),
                        model.content_changed[0].contains(uid),
                        snap_own[1].entries.get(uid).map(|e| e.modified),
                        model.content_changed[1].contains(uid)
                    ),
                );
            }
        }
    }
    // ... and the other way round: an entry whose contents both sides changed, with different
    // times, whose loser the winner's history does not hold, MUST be reported as a conflict: the
    // loser's side did change it, so it is no ordinary reload, and nothing the model knows makes
    // it one.
    if let Some(summary) = &merged {
        let reported: BTreeSet<&String> = summary
            .conflicts
            .iter()
            .filter_map(|id| model.uids.get(id))
            .collect();
        for (uid, a) in &snap_own[0].entries {
            let Some(b) = snap_own[1].entries.get(uid) else {
                continue;
            };
            if !(model.content_changed[0].contains(uid) && model.content_changed[1].contains(uid))
                || a.content == b.content
            {
                continue;
            }
            let (Some(ma), Some(mb)) = (a.modified, b.modified) else {
                continue;
            };
            if ma == mb {
                continue;
            }
            let (winner, loser) = if ma > mb { (a, b) } else { (b, a) };
            if winner.history.iter().any(|(_, c)| *c == loser.content) {
                continue;
            }
            if !reported.contains(uid) {
                run.fail(
                    "conflict-missing",
                    &format!(
                        "{uid} was changed in its contents by both sides (A modified {ma}, B modified {mb}), the winner's history does not hold the loser, and the merge reports no conflict for it: {summary:?}"
                    ),
                );
            }
        }
    }
    if outcome_second == SaveOutcome::NothingToSave && file_second != file_first {
        run.fail("save", "NothingToSave but the file changed");
    }
    kdbx::set_test_clock(Some(SAVE_T + 2));
    let mut pickup_wrote = false;
    // Where the file's merge can leave the side that merges it dirty, and the sides writing the
    // file again: a history cut by hand (a merge brings the versions back), and an entry that
    // only one side changed whose history lacks the version the base had (its first change was
    // a move, or a limit dropped it): the base's version is filed in the history by the merge.
    let stale_current = base_snap.entries.iter().any(|(uid, b)| {
        let (a, bb) = (
            model.touched[0].contains(uid),
            model.touched[1].contains(uid),
        );
        a != bb && {
            let x = usize::from(bb);
            !model.deleted_entries[x].contains(uid)
                && snap_own[x].entries.get(uid).is_some_and(|e| {
                    (e.modified, &e.content) != (b.modified, &b.content)
                        && !e.history.contains(&(b.modified, b.content.clone()))
                })
        }
    });
    // And with a limit on the history, which is applied to the union of two histories and does
    // not give back what an older merge dropped, so that what a merge keeps depends on the order.
    let cut_any = stale_current
        || base.limits != HistoryLimits::unlimited()
        || !model.history_cut[0].is_empty()
        || !model.history_cut[1].is_empty();
    if first == 0 {
        let r = expect(
            &run,
            "pickup",
            "merge_from_file of the first side",
            sides[first].vault.merge_from_file(),
        );
        let wrote = file_second != file_first;
        if r.is_some() != wrote {
            run.fail(
                "pickup",
                &format!(
                    "merge_from_file gave {r:?} though the file {} changed",
                    if wrote { "had" } else { "had not" }
                ),
            );
        }
        run.log.push(format!("pickup by merge_from_file -> {r:?}"));
    } else {
        let r = expect(
            &run,
            "pickup",
            "save of the first side",
            sides[first].vault.save(),
        );
        run.log.push(format!("pickup by save -> {r:?}"));
        pickup_wrote = r != SaveOutcome::NothingToSave;
        if pickup_wrote && !cut_any {
            run.fail("pickup", &format!("the pickup by save gave {r:?}: the first side had something the second's file lacks"));
        }
    }
    // The side that saved first knows the file it wrote: whatever the file holds that it does not
    // is the other side's, so picking it up is never a conflict.
    if let Some(picked) = sides[first]
        .vault
        .last_merge()
        .filter(|picked| !picked.conflicts.is_empty())
    {
        run.fail(
            "conflict",
            &format!(
                "the first side, which started from the file it wrote, found conflicts: {picked:?}"
            ),
        );
    }
    // Everybody picks up what the file holds. After a plain run there is nothing to do. A history
    // that a side cut by hand is united with the other side's history by a merge, though, so the
    // side that merges a file that lacks those versions is dirty with them, and has to write
    // them again: then the sides go on saving and merging until they agree (it takes one more
    // round, never more).
    let mut rounds = 0i64;
    loop {
        let mut acted = false;
        for index in [second, first] {
            let tag = sides[index].tag;
            if sides[index].vault.is_dirty() {
                if !cut_any {
                    run.fail(
                        "pickup",
                        &format!("{tag} is dirty after the merges, and nobody cut a history"),
                    );
                }
                kdbx::set_test_clock(Some(SAVE_T + 10 * (rounds + 1)));
                let r = expect(&run, "settle", "save", sides[index].vault.save());
                run.log.push(format!("settle: {tag} saved ({r:?})"));
                acted = true;
            }
            let m = expect(
                &run,
                "settle",
                "merge_from_file",
                sides[index].vault.merge_from_file(),
            );
            if m.is_some() {
                if !cut_any {
                    run.fail(
                        "pickup",
                        &format!("{tag} found the file changed again: {m:?}"),
                    );
                }
                run.log.push(format!("settle: {tag} merged {m:?}"));
                acted = true;
            }
        }
        if !acted {
            break;
        }
        rounds += 1;
        if rounds > 4 {
            run.fail("settle", "the sides do not agree after four more rounds");
        }
    }
    let file_end = fs::read(&path).unwrap();
    // The entries whose contents both sides changed: the conflicts, and the entries where the
    // version of one side is in the history of the other's (which are no conflict, but whose
    // version the merge protects all the same).
    let own_conflicts: BTreeSet<String> = model.content_changed[0]
        .intersection(&model.content_changed[1])
        .cloned()
        .chain(protected_loser.iter().cloned())
        .collect();
    // The entries whose histories are only compared loosely: those, and with a limit on the
    // history the ones that both sides touched in any way (an edit put back, a move, a history cut
    // by hand): the side that merges first trims the union of two histories to the limit, and the
    // other side, which still holds a version that was trimmed, brings it back when it picks the
    // file up and it fits again.
    let mut not_compared = own_conflicts.clone();
    if base.limits != HistoryLimits::unlimited() {
        not_compared.extend(model.touched[0].intersection(&model.touched[1]).cloned());
        not_compared.extend(model.history_cut[0].iter().cloned());
        not_compared.extend(model.history_cut[1].iter().cloned());
    }
    let second_snap = snap(
        &expect(
            &run,
            "reopen",
            "the file of the merging save does not open",
            Vault::from_bytes(&file_second, &creds()),
        ),
        &run,
    );
    if rounds == 0 && !pickup_wrote && file_end != file_second {
        run.fail("pickup", "the pickup changed the file");
    }

    // A history limit of 0 versions: the merge that files a loser leaves it one version over the
    // limit, and nothing else is over it, in the file that the merging save wrote (an entry that
    // only one side changed gets no loser, and with it nothing to keep); once the sides have
    // picked the file up, the limit applies to the loser as to any version and nothing is over.
    if base.limits.max_items == Some(0) {
        let conflicts: Vec<&String> = merged
            .iter()
            .flat_map(|m| &m.conflicts)
            .filter_map(|id| model.uids.get(id))
            .collect();
        for (uid, entry) in &second_snap.entries {
            if !entry.history.is_empty() && !conflicts.contains(&uid) {
                run.fail(
                    "limit-zero",
                    &format!(
                        "{uid} has {} versions in the file of the merging save, over a limit of 0, and is no conflict",
                        entry.history.len()
                    ),
                );
            }
        }
    }

    // the files: the pool, protection, reopening
    for (what, bytes) in [
        ("the first side's file", &file_first),
        ("the final file", &file_end),
    ] {
        match raw_pool(bytes) {
            Ok((unreferenced, duplicates, unprotected)) => {
                if unreferenced > 0 {
                    run.fail(
                        "pool",
                        &format!("{what}: {unreferenced} unreferenced items"),
                    );
                }
                if duplicates > 0 {
                    run.fail("pool", &format!("{what}: {duplicates} repeated items"));
                }
                if unprotected > 0 {
                    run.fail(
                        "protection",
                        &format!("{what}: {unprotected} unprotected attachments"),
                    );
                }
            }
            Err(e) => run.fail("reopen", &format!("{what}: {e}")),
        }
    }
    expect(
        &run,
        "reopen",
        "the first side's file does not open",
        Vault::from_bytes(&file_first, &creds()),
    );
    let disk = expect(
        &run,
        "reopen",
        "the final file does not open",
        Vault::open(&path, &creds()),
    );

    // convergence
    let end = [snap(&sides[0].vault, &run), snap(&sides[1].vault, &run)];
    let on_disk = snap(&disk, &run);
    // With a limit on the history, the versions that a side kept depend on the merges it made
    // (a limit is applied to the union of two histories and a version it dropped is not given
    // back by a file that has it, which is clean as far as the side can tell), so then the
    // history of a side is compared only as far as being in the file's, in order.
    let limited_history = base.limits != HistoryLimits::unlimited();
    for (what, s) in [("A", &end[0]), ("B", &end[1])] {
        // The same, history included, for every entry that was not a conflict of the merging
        // save. For a conflict the file holds the loser that the merging save kept over the
        // limit, and the side that picked it up may have applied the limit to it since: its
        // history is the file's without versions (at most the loser), in order.
        let (mine, file) = (
            s.without_bin().without_history_of(&not_compared),
            on_disk.without_bin().without_history_of(&not_compared),
        );
        if mine != file {
            run.fail(
                "convergence",
                &format!("{what} differs from the file:\n  {}", mine.diff(&file)),
            );
        }
        for uid in own_conflicts
            .iter()
            .filter(|uid| !model.history_cut.iter().any(|cut| cut.contains(*uid)))
        {
            let (Some(entry), Some(in_file)) = (s.entries.get(uid), on_disk.entries.get(uid))
            else {
                continue;
            };
            let within = |small: &[(Option<i64>, Content)], big: &[(Option<i64>, Content)]| {
                let mut rest = big.iter();
                small.iter().all(|v| rest.any(|w| w == v)) && big.len() <= small.len() + 1
            };
            // For an ordinary reload (no conflict) the loser that the merge protected takes its
            // room in the side's memory, which is clean, and a version of the file's that did not
            // fit is not in it, while the file (written by the other side, or by this one before)
            // does not have the loser: so the side's history is the file's with at most one
            // version of its own, in order, and the file has at most one more.
            let plain_ok = plain_update.contains(uid) && {
                let present: Vec<_> = entry
                    .history
                    .iter()
                    .filter(|v| in_file.history.contains(v))
                    .collect();
                let mut rest = in_file.history.iter();
                let ordered = present.iter().all(|v| rest.any(|w| w == *v));
                entry.history.len() - present.len() <= 1
                    && ordered
                    && in_file.history.len() <= entry.history.len() + 1
            };
            let ok = within(&entry.history, &in_file.history) || plain_ok;
            if !ok {
                run.fail(
                    "convergence-history",
                    &format!("{what}: the history of the conflict {uid} is not the file's without at most one version:\n  {}", s.diff(&on_disk)),
                );
            }
        }
    }

    // what must be there, and what must not
    let deleted_entries: BTreeSet<&String> = model.deleted_entries[0]
        .iter()
        .chain(&model.deleted_entries[1])
        .collect();
    for uid in &model.ever_entries {
        if !deleted_entries.contains(uid) && !on_disk.entries.contains_key(uid) {
            run.fail(
                "lost-entry",
                &format!("entry {uid} was deleted by nobody and is gone"),
            );
        }
    }
    for uid in on_disk.entries.keys() {
        if !model.ever_entries.contains(uid) {
            run.fail("phantom", &format!("entry {uid} never existed"));
        }
    }
    for uid in &model.ever_entries {
        // deleted by one side, not touched or deleted by the other: the deletion wins
        for (s, o) in [(0, 1), (1, 0)] {
            if model.deleted_entries[s].contains(uid)
                && !model.touched[o].contains(uid)
                && !model.deleted_entries[o].contains(uid)
                && on_disk.entries.contains_key(uid)
            {
                run.fail(
                    "deletion-lost",
                    &format!("entry {uid} was deleted by {} and not touched by the other side, and is back", if s == 0 { "A" } else { "B" }),
                );
            }
        }
    }
    let deleted_groups: BTreeSet<&String> = model.deleted_groups[0]
        .iter()
        .chain(&model.deleted_groups[1])
        .collect();
    for label in &model.ever_groups {
        if !deleted_groups.contains(label) && !on_disk.groups.contains_key(label) {
            run.fail(
                "lost-group",
                &format!("group {label} was deleted by nobody and is gone"),
            );
        }
    }
    for (uid, entry) in &on_disk.entries {
        let a = model.touched[0].contains(uid);
        let b = model.touched[1].contains(uid);
        if !deleted_entries.contains(uid) {
            let expected = match (a, b) {
                (false, false) => base_snap.entries.get(uid),
                (true, false) => snap_own[0].entries.get(uid),
                (false, true) => snap_own[1].entries.get(uid),
                (true, true) => None,
            };
            // The history of an entry that one side changed is not compared exactly (the rest of
            // the entry is): the changed side's versions must all be there, in order, and every
            // other version must be one of the base's (its history, or its current version).
            // Exactly is too much to ask: (1) the base's current version, which the other side
            // still has, is filed in the history by the merge when the changed side's history
            // lacks it, which is so whenever its first change was a move, and a conflict is
            // reported; (2) a side that cut the history of an entry by hand has it back after
            // a merge with a side that still has the versions (histories are united); (3) with a
            // limit on the history, the union holds an older version that the changed side had
            // dropped to make room (and the base's version that the merge files, which has the
            // content of one the changed side holds, takes room that a version of the changed
            // side had): with a limit its versions need only be among the changed side's and the
            // base's.
            let loose = a != b;
            let limited = base.limits != HistoryLimits::unlimited();
            let same = |expected: Option<&EntrySnap>| match expected {
                Some(e) if loose => {
                    let strip = |x: &EntrySnap| EntrySnap {
                        history: Vec::new(),
                        ..x.clone()
                    };
                    let mut rest = entry.history.iter();
                    let own_in_order = e.history.iter().all(|v| rest.any(|w| w == v));
                    // the base's own versions: its history and its current version, which a
                    // merge files in the history when the changed side lacks it
                    let base_versions: Vec<(Option<i64>, Content)> = base_snap
                        .entries
                        .get(uid)
                        .map(|b| {
                            let mut all = b.history.clone();
                            all.push((b.modified, b.content.clone()));
                            all
                        })
                        .unwrap_or_default();
                    let others_are_base = entry
                        .history
                        .iter()
                        .all(|w| e.history.contains(w) || base_versions.contains(w));
                    strip(e) == strip(entry) && (limited || own_in_order) && others_are_base
                }
                other => other == Some(entry),
            };
            if (a != b || !a) && !same(expected) {
                run.fail(
                    "one-sided",
                    &format!(
                        "entry {uid} (touched by A {a}, by B {b}) is not the version of the side that changed it:\n  {}",
                        match expected {
                            Some(e) => {
                                let mut x = Snapshot { database_name: String::new(), recycle_bin_enabled: false, groups: BTreeMap::new(), entries: BTreeMap::new() };
                                let mut y = x.clone();
                                x.entries.insert(uid.clone(), e.clone());
                                y.entries.insert(uid.clone(), entry.clone());
                                x.diff(&y)
                            }
                            None => "it did not exist there".to_owned(),
                        }
                    ),
                );
            }
        }
        // An entry both sides changed: the version of each side (its current one) is the current
        // version of the file that the merging save wrote, or in its history, also with limits on
        // the history: a version that lost a conflict is never trimmed by the merge that filed
        // it. (A later merge applies the limits as ever: a history is a window of the newest
        // versions, and the sides that pick the file up and settle do not know which version
        // was a conflict's loser once the merge is over.)
        if let (true, Some(written)) = (
            model.content_changed[0].contains(uid)
                && model.content_changed[1].contains(uid)
                && !deleted_entries.contains(uid),
            second_snap.entries.get(uid),
        ) {
            {
                for (x, side) in [(0, "A"), (1, "B")] {
                    if let Some(own) = snap_own[x].entries.get(uid) {
                        let present = written.content == own.content
                            || written.history.iter().any(|(_, c)| *c == own.content);
                        if !present {
                            run.fail(
                                "loser-lost",
                                &format!(
                                    "entry {uid} was changed by both sides, and the version of {side} (modified {:?}) is neither the entry nor in its history in the file that the merging save wrote (limits {:?})\n  its content: {}\n  the entry: {:?}: {}\n  the history: {:?}",
                                    own.modified,
                                    base.limits,
                                    show(&own.content),
                                    written.modified,
                                    show(&written.content),
                                    written.history.iter().map(|(m, c)| format!("{m:?} {}", show(c))).collect::<Vec<_>>()
                                ),
                            );
                        }
                    }
                }
            }
        }
        // every version that is there is one that some side had
        let mut versions = vec![(entry.modified, &entry.content)];
        versions.extend(entry.history.iter().map(|(m, c)| (*m, c)));
        for (modified, content) in versions {
            let known = model.seen.get(&(uid.clone(), modified));
            if !known.is_some_and(|k| k.contains(content)) {
                run.fail(
                    "version",
                    &format!(
                        "entry {uid} has a version at {modified:?} that no side had: {}\n  sides had: {:?}",
                        show(content),
                        known.map(|k| k.iter().map(show).collect::<Vec<_>>())
                    ),
                );
            }
        }
    }

    if base.limits.max_items == Some(0) {
        // The merge that filed a loser left it in the history of the side that merged and in the
        // file it wrote, and nowhere else is a version over the limit: the side that picked that
        // file up applied the limit (it is clean all the same: the file lacks nothing of what it
        // has), and the other side holds the loser until it next saves or merges something.
        let conflicts: Vec<&String> = own_conflicts.iter().collect();
        for (what, s, may_hold) in [
            ("A", &end[0], first != 0),
            ("B", &end[1], first != 1),
            ("the file", &on_disk, true),
        ] {
            for (uid, entry) in &s.entries {
                if !entry.history.is_empty() && !(may_hold && conflicts.contains(&uid)) {
                    run.fail(
                        "limit-zero",
                        &format!(
                            "{what}: {uid} has {} versions in its history, over a limit of 0, and is not a conflict that the side holds",
                            entry.history.len()
                        ),
                    );
                }
            }
        }
    }

    // which group is the recycle bin (it is a setting of the database, merged by its own time)
    for (what, s) in [("A", &end[0]), ("B", &end[1])] {
        let (mine, file) = (
            s.without_history_of(&not_compared),
            on_disk.without_history_of(&not_compared),
        );
        if mine != file {
            run.fail(
                "recycle-bin",
                &format!(
                    "{what} differs from the file in which group is the recycle bin:\n  {}",
                    mine.diff(&file)
                ),
            );
        }
    }

    // merging again changes nothing
    for (index, label) in [(first, "the first side"), (second, "the second side")] {
        let again = expect(
            &run,
            "idempotence",
            "merge_from_file again",
            sides[index].vault.merge_from_file(),
        );
        if again.is_some() {
            run.fail(
                "idempotence",
                &format!("{label}: merge_from_file again gave {again:?}"),
            );
        }
        let again = expect(&run, "idempotence", "save again", sides[index].vault.save());
        if again != SaveOutcome::NothingToSave {
            run.fail(
                "idempotence",
                &format!("{label}: save again gave {again:?}"),
            );
        }
        let again = expect(
            &run,
            "idempotence",
            "merge_bytes of the file again",
            sides[index].vault.merge_bytes(&file_end),
        );
        if again.is_some() {
            run.fail(
                "idempotence",
                &format!("{label}: merge_bytes of the known file gave {again:?}"),
            );
        }
    }
    // the same content under other bytes (the other side's, and the vault's own)
    for (index, label) in [(first, "the first side"), (second, "the second side")] {
        let other = 1 - index;
        let copies = [
            (
                "the other side's content",
                expect(
                    &run,
                    "idempotence",
                    "to_bytes",
                    sides[other].vault.to_bytes(),
                ),
            ),
            (
                "its own content",
                expect(
                    &run,
                    "idempotence",
                    "to_bytes",
                    sides[index].vault.to_bytes(),
                ),
            ),
        ];
        // With a limit on the history, merging a copy may change the history of an entry that
        // both sides changed, and only that: the side whose merge filed a loser still holds it
        // over the limit, and its first merge after that applies the limit; and a side that
        // dropped versions to make room gets them back from a copy that still has them when the
        // room is there again. Such a change is a real one (the summary reports it, the vault is
        // dirty if it has to be written); everything else must stay as it is, reported as nothing.
        let tolerated = if limited_history {
            not_compared.clone()
        } else {
            BTreeSet::new()
        };
        let mut may_be_dirty = false;
        for (what, bytes) in copies {
            let before = snap(&sides[index].vault, &run);
            let summary = expect(
                &run,
                "idempotence",
                "merge_bytes of a copy",
                sides[index].vault.merge_bytes(&bytes),
            );
            let after = snap(&sides[index].vault, &run);
            let (b, a) = (
                before.without_history_of(&tolerated),
                after.without_history_of(&tolerated),
            );
            if a != b {
                run.fail(
                    "idempotence",
                    &format!(
                        "{label}: merging {what} again changed the content:\n  {}",
                        b.diff(&a)
                    ),
                );
            }
            let history_moved = tolerated
                .iter()
                .any(|uid| before.entries.get(uid) != after.entries.get(uid));
            // The vault can be dirty because of a history that may change and settled to what it
            // was (the snapshots do not show it): only where there is none is dirty a failure.
            may_be_dirty |= history_moved
                || tolerated
                    .iter()
                    .any(|uid| before.entries.contains_key(uid) || after.entries.contains_key(uid));
            if !history_moved {
                match summary {
                    Some(s) if s.is_empty() => {}
                    other => run.fail(
                        "idempotence",
                        &format!("{label}: merging {what} again reported {other:?}"),
                    ),
                }
                if sides[index].vault.is_dirty() && !may_be_dirty {
                    run.fail(
                        "idempotence",
                        &format!("{label}: merging {what} again made the vault dirty"),
                    );
                }
            }
        }
    }
    kdbx::set_test_clock(None);
    // The entries whose histories of the two orders are not compared (see `run_seed`).
    (on_disk, run.log, not_compared)
}

fn run_seed(seed: u64, max_ops: usize) {
    let data = contents();
    kdbx::set_test_clock(None);
    let mut rng = Rng(seed);
    let base = build_base(&mut rng, &data);
    let base_vault = Vault::from_bytes(&base.bytes, &creds()).unwrap();
    let base_snap =
        Snapshot::of(&base_vault).unwrap_or_else(|e| panic!("[setup] seed {seed}: the base: {e}"));
    let ops_rng = Rng(rng.next());
    let (one, log_one, conflicts_one) =
        run_order(seed, 0, &base, &base_snap, Rng(ops_rng.0), max_ops, &data);
    let (two, log_two, conflicts_two) =
        run_order(seed, 1, &base, &base_snap, Rng(ops_rng.0), max_ops, &data);
    // The histories are the same in both orders, limits or not, except for two kinds of entries.
    // (1) Entries that both sides changed: the file that the merging save wrote holds the loser
    // (protected from that merge's limits), and what the file holds after that depends on which
    // side wrote it last: the one that picked it up applied the limits, and writes only if it
    // had something else to write. (2) With a limit on the history, entries whose history a side
    // cut by hand: the versions come back from the side that still has them, and which of them
    // the limit then keeps depends on who merged first.
    let conflicts: BTreeSet<String> = conflicts_one.union(&conflicts_two).cloned().collect();
    let (one_cmp, two_cmp) = (
        one.without_bin().without_history_of(&conflicts),
        two.without_bin().without_history_of(&conflicts),
    );
    if one_cmp != two_cmp {
        panic!(
            "[direction] seed {seed}: the two orders end differently (A first / B first):\n  {}\nlog (A first):\n{}\nlog (B first):\n{}",
            one_cmp.diff(&two_cmp),
            log_one.join("\n"),
            log_two.join("\n")
        );
    }
}

/// `KEEDEX_FUZZ_NO_GROUP_DELETE=1` leaves out the operations that delete groups, to look at what
/// else there is when those (see the findings in the report of the test) are in the way.
fn group_deletes() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("KEEDEX_FUZZ_NO_GROUP_DELETE").map_or(true, |v| v != "1"))
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

#[test]
fn merging_converges_and_loses_nothing_for_every_seed() {
    let seeds = env("KEEDEX_FUZZ_SEEDS", 60);
    let start = env("KEEDEX_FUZZ_START", 0);
    let max_ops = usize::try_from(env("KEEDEX_FUZZ_STEPS", 12)).unwrap();
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    template();
    let began = std::time::Instant::now();
    let failures = std::sync::Mutex::new(Vec::<(u64, String)>::new());
    std::thread::scope(|scope| {
        for worker in 0..threads {
            let failures = &failures;
            scope.spawn(move || {
                let mut seed = start + worker as u64;
                while seed < start + seeds {
                    if let Err(panic) = std::panic::catch_unwind(|| run_seed(seed, max_ops)) {
                        let message = panic
                            .downcast_ref::<String>()
                            .cloned()
                            .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                            .unwrap_or_default();
                        failures.lock().unwrap().push((seed, message));
                    }
                    kdbx::set_test_clock(None);
                    seed += threads as u64;
                }
            });
        }
    });
    let mut failures = failures.into_inner().unwrap();
    failures.sort();
    let class = |message: &str| {
        message
            .split(']')
            .next()
            .unwrap_or_default()
            .trim_start_matches('[')
            .to_owned()
    };
    let mut classes: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for (seed, message) in &failures {
        classes.entry(class(message)).or_default().push(*seed);
    }
    eprintln!(
        "seeds {start}..{} ({max_ops} operations at most per side): {} failed in {:.1?}",
        start + seeds,
        failures.len(),
        began.elapsed()
    );
    for (class, seeds) in &classes {
        eprintln!(
            "  {class}: {} seeds, the first {:?}",
            seeds.len(),
            seeds.iter().take(10).collect::<Vec<_>>()
        );
    }
    if let Some((seed, message)) = failures.first() {
        panic!(
            "{} of {seeds} seeds failed; the first, seed {seed}:\n{message}",
            failures.len()
        );
    }
}

// ---- older copies of the file -------------------------------------------------------------------
//
// A third kind of writer. Two vaults, A (even seconds) and B (odd ones), edit and save properly:
// `save` merges the file when it changed. The third writer, C, holds an OLDER copy of the file (one
// taken earlier in the same run, at the start of it or at any later save), makes edits of its own
// at a time that is pinned before the newest edit of the run or after it, and drops its bytes on
// the path without merging: a sync client resolving a conflict, a restored backup, a device that
// never saw the newest save.
//
// The hard check, made after every merge a proper writer does (`save` that merged and
// `merge_from_file`), on the vault and on the file that a save wrote: **a version that the vault
// held before the merge, its current content or one in its history, is the entry's current
// content or in its history after it.** A content that some writer saved and that nobody replaced
// by a later edit of the entry is such a version for every vault that read it; the copy that
// replaced the file does not unsave it.
//
// The exceptions are exactly these:
//
// * the entry is gone, which needs a deletion (an entry that was deleted by anyone, at a second
//   that is not earlier than the second the vault last modified the entry at: an older deletion,
//   say one by C, does not delete an entry a later edit has touched);
// * with a history limit of 0 versions nothing is kept over the limit by an ordinary reload, so
//   the current version is not checked then;
// * for the versions of the HISTORY (not the current version, which is always checked, with any
//   limit on the count of versions, and with a size limit too): the history limit of the
//   database is smaller than the number of versions involved. With a limit of `n` versions, a
//   version of a history is checked only when the versions the entry ever had, over the whole run
//   (the current ones and the histories of every vault and every copy, a version that is the
//   entry in one place and in a history in another counted once, but its second copy in the
//   history takes a place in the history all the same), are at most `n` in number: then all of
//   them fit at once. With a size limit on the history the versions of a history are not checked
//   (which versions fit is not for the test to say). So the check of the history bites with no
//   limit, and with a limit for the entries that were edited rarely; the check of the current
//   version bites always.
//
// And, once the writers have settled (each saves and picks the file up until nothing changes),
// all three agree on what every entry is, whatever its history.

const STALE_STEPS: usize = 14;

/// Every version an entry had in any vault or copy of the run, as (second, content): the current
/// ones and those of the histories alike, a version that is the entry in one place and in a
/// history in another counted once.
type Seen = BTreeMap<String, BTreeSet<(Option<i64>, String)>>;

fn note_seen(seen: &mut Seen, snap: &Snapshot) {
    for (uid, e) in &snap.entries {
        let versions = seen.entry(uid.clone()).or_default();
        versions.insert((e.modified, show(&e.content)));
        versions.extend(e.history.iter().map(|(m, c)| (*m, show(c))));
    }
}

fn uids_of(vault: &Vault) -> BTreeSet<String> {
    entry_ids(vault)
        .into_iter()
        .filter_map(|id| {
            content_now(vault, id)
                .ok()
                .and_then(|(_, _, c)| uid_of(&c).map(str::to_owned))
        })
        .collect()
}

/// One random edit for the older-copies test: only operations that change an entry or remove it
/// (and add one), each with its own second `t`. Returns the description and the uids it removed.
fn stale_op(
    vault: &mut Vault,
    rng: &mut Rng,
    t: i64,
    tag: char,
    counter: &mut u32,
    data: &[Vec<u8>],
) -> (String, BTreeSet<String>) {
    let before = uids_of(vault);
    let entries = entry_ids(vault);
    let groups = group_ids(vault);
    let gid = groups[rng.below(groups.len())];
    let op = if entries.is_empty() {
        0
    } else {
        rng.below(100)
    };
    let id = if entries.is_empty() {
        None
    } else {
        Some(entries[rng.below(entries.len())])
    };
    let desc = match (op, id) {
        (0..=9, _) | (_, None) => {
            let uid = format!("{tag}s{counter}");
            *counter += 1;
            let r = vault.add_entry(
                gid,
                NewEntry::new(format!("T{t}"))
                    .with_user_name("user")
                    .with_password(format!("P{t}"))
                    .with_field(NewField::new("uid", uid.clone(), false)),
            );
            format!("add_entry({uid}) -> {}", r.is_ok())
        }
        (10..=44, Some(id)) => {
            let changes = match rng.below(3) {
                0 => EntryChanges::new().with_title(format!("T{t}")),
                1 => EntryChanges::new().with_notes(format!("N{t}")),
                _ => EntryChanges::new().with_password(format!("P{t}")),
            };
            format!(
                "update_entry({id}) -> {:?}",
                vault.update_entry(id, changes)
            )
        }
        (45..=54, Some(id)) => format!(
            "set_field({id}) -> {:?}",
            vault.update_entry(
                id,
                EntryChanges::new().set_field(NewField::new("f1", format!("V{t}"), false))
            )
        ),
        (55..=64, Some(id)) => {
            let d = rng.pick(data).clone();
            let name = *rng.pick(&NAMES);
            format!(
                "add_attachment({id}, {name}) -> {:?}",
                vault.add_attachment(id, name, &d)
            )
        }
        (65..=76, Some(id)) => format!("move_entry({id}) -> {:?}", vault.move_entry(id, gid)),
        (77..=88, Some(id)) => format!(
            "delete_entry_permanently({id}) -> {:?}",
            vault.delete_entry_permanently(id)
        ),
        (_, Some(id)) => format!("clear_history({id}) -> {:?}", vault.clear_history(id)),
    };
    let after = uids_of(vault);
    (
        format!("{tag}@{t}: {desc}"),
        before.difference(&after).cloned().collect(),
    )
}

/// The versions of an entry in a snapshot: its current content and its history.
fn versions_of(e: &EntrySnap) -> Vec<(Option<i64>, &Content)> {
    let mut all = vec![(e.modified, &e.content)];
    all.extend(e.history.iter().map(|(m, c)| (*m, c)));
    all
}

/// The hard check: nothing a vault held is lost by a merge (see above).
#[allow(clippy::too_many_arguments)]
fn check_nothing_lost(
    run: &Run,
    what: &str,
    before: &Snapshot,
    after: &Snapshot,
    seen: &Seen,
    deleted_at: &BTreeMap<String, i64>,
    limits: &HistoryLimits,
    conflicts: &BTreeSet<String>,
) {
    for (uid, entry) in &before.entries {
        let Some(now) = after.entries.get(uid) else {
            let legitimately = deleted_at
                .get(uid)
                .is_some_and(|t| entry.modified.is_none_or(|m| *t >= m));
            if !legitimately {
                run.fail(
                    "stale-entry-lost",
                    &format!(
                        "{what}: entry {uid} (modified {:?}) is gone after the merge, and no deletion at or after that second is known (deletions: {:?})",
                        entry.modified,
                        deleted_at.get(uid)
                    ),
                );
            }
            continue;
        };
        let kept = versions_of(now);
        // The version the vault had as the entry (hard): after the merge it is the entry or in its
        // history, whatever the number of versions and whatever the limits (a size limit too: the
        // version that the winner's history holds is protected, and the one that was filed is
        // owed to the file and written by the next save), and in the file that the vault's next
        // save writes (this check is made on both). The one exception: a limit of 0 versions
        // (there is no room for any version: a conflict's loser is kept over it, an ordinary
        // reload's is not). Only the ordinary reload's loser is exempt: the entry of a conflict
        // (reported by the merges that made `after`) is checked at a limit of 0 too.
        if (limits.max_items != Some(0) || conflicts.contains(uid))
            && !kept.iter().any(|(_, c)| **c == entry.content)
        {
            run.fail(
                "stale-current-lost",
                &format!(
                    "{what}: the current version of {uid} (modified {:?}) was held before the merge and is neither the entry nor in its history after it (limits {limits:?})\n  the version: {}\n  now: {:?}: {}\n  history: {:?}",
                    entry.modified,
                    show(&entry.content),
                    now.modified,
                    show(&now.content),
                    now.history.iter().map(|(m, c)| format!("{m:?} {}", show(c))).collect::<Vec<_>>(),
                ),
            );
        }
        // The versions of its history: the number of versions that the limits allow decides.
        if limits.max_size_bytes.is_some() {
            continue;
        }
        for (modified, content) in versions_of(entry).into_iter().skip(1) {
            if kept.iter().any(|(_, c)| *c == content) {
                continue;
            }
            if let Some(n) = limits.max_items {
                let involved = seen.get(uid).map_or(0, BTreeSet::len);
                if involved > n as usize {
                    continue;
                }
            }
            run.fail(
                "stale-version-lost",
                &(format!(
                    "{what}: the version of {uid} modified at {modified:?} was held before the merge and is neither the entry nor in its history after it (limits {limits:?})\n  the version: {}\n  now: {:?}: {}\n  history: {:?}",
                    show(content),
                    now.modified,
                    show(&now.content),
                    now.history.iter().map(|(m, c)| format!("{m:?} {}", show(c))).collect::<Vec<_>>()
                )
                    + &format!(
                        "\n  before: {:?}: {}\n  history: {:?}\n  seen: {:?}",
                        entry.modified,
                        show(&entry.content),
                        entry.history.iter().map(|(m, c)| format!("{m:?} {}", show(c))).collect::<Vec<_>>(),
                        seen.get(uid)
                    )),
            );
        }
    }
}

fn run_stale_seed(seed: u64, max_ops: usize) {
    let data = contents();
    kdbx::set_test_clock(None);
    let mut rng = Rng(seed ^ 0x57A1_E000_0000_0000);
    // Half of the seeds have no limit on the history: that is where the check bites.
    let want_unlimited = rng.below(2) == 0;
    let base = loop {
        let candidate = build_base(&mut rng, &data);
        if !want_unlimited || candidate.limits == HistoryLimits::unlimited() {
            break candidate;
        }
    };
    let mut run = Run {
        seed,
        order: "older copies",
        log: vec![format!("limits {:?}", base.limits)],
    };
    let dir = TempDir::new(seed + 0x5_0000_0000);
    let path = dir.0.join("db.kdbx");
    fs::write(&path, &base.bytes).unwrap();
    let open = || {
        expect(
            &Run {
                seed,
                order: "older copies",
                log: Vec::new(),
            },
            "setup",
            "open",
            Vault::open(&path, &creds()),
        )
    };
    let mut writers = [open(), open()];
    let mut counters = [0u32; 3];
    let mut copies: Vec<Vec<u8>> = vec![base.bytes.clone()];
    let mut used: BTreeSet<i64> = BTreeSet::new();
    let mut last_t = OPS_T;
    let mut seen = Seen::new();
    let mut deleted_at: BTreeMap<String, i64> = BTreeMap::new();
    let snapshot = |run: &Run, vault: &Vault| match Snapshot::of(vault) {
        Ok(s) => s,
        Err(e) => run.fail("snapshot", &e),
    };
    note_seen(&mut seen, &snapshot(&run, &writers[0]));
    // what each writer held when it last synced with the file (the start, a merge or a save):
    // the entries that differ from it are the ones the writer changed since its base
    let mut synced = [snapshot(&run, &writers[0]), snapshot(&run, &writers[1])];

    let next_t = |parity: i64, used: &mut BTreeSet<i64>, last_t: &mut i64| {
        let mut t = *last_t + 1;
        while t % 2 != parity || used.contains(&t) {
            t += 1;
        }
        used.insert(t);
        *last_t = t;
        t
    };

    let steps = 3 + rng.below(STALE_STEPS - 2);
    for step in 0..steps {
        let choice = rng.below(10);
        if choice <= 5 {
            // a proper writer: some edits, then a merging save or a pick-up
            let w = rng.below(2);
            let tag = if w == 0 { 'A' } else { 'B' };
            for _ in 0..rng.below(max_ops / 2 + 1) {
                let t = next_t(w as i64, &mut used, &mut last_t);
                kdbx::set_test_clock(Some(t));
                let (line, removed) =
                    stale_op(&mut writers[w], &mut rng, t, tag, &mut counters[w], &data);
                run.log.push(line);
                for uid in removed {
                    let slot = deleted_at.entry(uid).or_insert(t);
                    *slot = (*slot).max(t);
                }
            }
            note_seen(&mut seen, &snapshot(&run, &writers[w]));
            let before = snapshot(&run, &writers[w]);
            let changed_by_the_writer: BTreeSet<String> = before
                .entries
                .iter()
                .filter(|(uid, entry)| {
                    synced[w]
                        .entries
                        .get(*uid)
                        .is_none_or(|old| old.content != entry.content)
                })
                .map(|(uid, _)| uid.clone())
                .collect();
            last_t += 1;
            kdbx::set_test_clock(Some(last_t));
            let action = rng.below(3);
            let mut merged = false;
            let mut conflicts: BTreeSet<String> = BTreeSet::new();
            if action != 0 {
                let r = expect(
                    &run,
                    "merge",
                    "merge_from_file",
                    writers[w].merge_from_file(),
                );
                merged |= r.is_some();
                conflicts.extend(conflict_uids(&writers[w], r.as_ref()));
                run.log
                    .push(format!("step {step}: {tag} merge_from_file -> {r:?}"));
            }
            let mut wrote = false;
            if action != 1 {
                let r = expect(&run, "save", "save", writers[w].save());
                merged |= writers[w].last_merge().is_some() && r == SaveOutcome::Saved;
                wrote = r == SaveOutcome::Saved;
                conflicts.extend(conflict_uids(&writers[w], writers[w].last_merge()));
                run.log.push(format!("step {step}: {tag} save -> {r:?}"));
            }
            let after = snapshot(&run, &writers[w]);
            note_seen(&mut seen, &after);
            synced[w] = after.clone();
            // at a limit of 0 only the loser of an ordinary reload is exempt: the entries that the
            // writer changed since its base are checked as well as the reported conflicts
            conflicts.extend(changed_by_the_writer);
            if merged || action == 2 {
                check_nothing_lost(
                    &run,
                    &format!("step {step}: {tag}'s vault"),
                    &before,
                    &after,
                    &seen,
                    &deleted_at,
                    &base.limits,
                    &conflicts,
                );
            }
            if action == 1 && !writers[w].is_dirty() {
                // a clean vault is not saved when the app quits: everything that it held before
                // the merge must be in the file as it is on disk now (what the vault filed from
                // its own and the file lacks is owed to the file, and the vault is dirty)
                let file = fs::read(&path).unwrap();
                let on_disk = snapshot(
                    &run,
                    &expect(
                        &run,
                        "reopen",
                        "the file",
                        Vault::from_bytes(&file, &creds()),
                    ),
                );
                note_seen(&mut seen, &on_disk);
                check_nothing_lost(
                    &run,
                    &format!("step {step}: the file under {tag}'s clean vault"),
                    &before,
                    &on_disk,
                    &seen,
                    &deleted_at,
                    &base.limits,
                    &conflicts,
                );
            }
            if wrote {
                let file = fs::read(&path).unwrap();
                let on_disk = snapshot(
                    &run,
                    &expect(
                        &run,
                        "reopen",
                        "the file",
                        Vault::from_bytes(&file, &creds()),
                    ),
                );
                note_seen(&mut seen, &on_disk);
                check_nothing_lost(
                    &run,
                    &format!("step {step}: the file {tag} saved"),
                    &before,
                    &on_disk,
                    &seen,
                    &deleted_at,
                    &base.limits,
                    &conflicts,
                );
                copies.push(file);
            }
        } else if choice <= 7 {
            let file = fs::read(&path).unwrap();
            run.log
                .push(format!("step {step}: a copy of the file is taken"));
            copies.push(file);
        } else {
            // the older copy replaces the file, with edits of its own at pinned seconds
            let k = rng.below(copies.len());
            let mut c = expect(
                &run,
                "setup",
                "open a copy",
                Vault::from_bytes(&copies[k], &creds()),
            );
            let later = rng.below(2) == 0;
            run.log.push(format!(
                "step {step}: C holds copy {k} of {}, its edits are {}",
                copies.len(),
                if later {
                    "after the newest edit"
                } else {
                    "before the newest edit"
                }
            ));
            let before_c = snapshot(&run, &c);
            note_seen(&mut seen, &before_c);
            for _ in 0..rng.below(4) {
                let t = if later {
                    let mut t = last_t + 1 + rng.below(6) as i64;
                    while used.contains(&t) {
                        t += 1;
                    }
                    used.insert(t);
                    t
                } else {
                    let free: Vec<i64> = (OPS_T..last_t).filter(|t| !used.contains(t)).collect();
                    if free.is_empty() {
                        continue;
                    }
                    let t = *rng.pick(&free);
                    used.insert(t);
                    t
                };
                kdbx::set_test_clock(Some(t));
                let (line, removed) = stale_op(&mut c, &mut rng, t, 'C', &mut counters[2], &data);
                run.log.push(line);
                for uid in removed {
                    let slot = deleted_at.entry(uid).or_insert(t);
                    *slot = (*slot).max(t);
                }
            }
            if later {
                // the proper writers' later edits go after C's
                last_t = used.iter().next_back().copied().unwrap_or(last_t);
            }
            note_seen(&mut seen, &snapshot(&run, &c));
            kdbx::set_test_clock(Some(last_t + 1));
            let bytes = expect(&run, "stale", "to_bytes", c.to_bytes());
            fs::write(&path, &bytes).unwrap();
        }
    }

    // everybody settles: save (merging) and pick up, until nothing changes
    for round in 0..6 {
        let mut acted = false;
        for (w, writer) in writers.iter_mut().enumerate() {
            last_t += 2;
            kdbx::set_test_clock(Some(last_t));
            let before = snapshot(&run, &*writer);
            let m = expect(&run, "settle", "merge_from_file", writer.merge_from_file());
            let mut conflicts = conflict_uids(writer, m.as_ref());
            let r = expect(&run, "settle", "save", writer.save());
            conflicts.extend(conflict_uids(writer, writer.last_merge()));
            acted |= m.is_some() || r == SaveOutcome::Saved;
            let after = snapshot(&run, &*writer);
            note_seen(&mut seen, &after);
            check_nothing_lost(
                &run,
                &format!("settling, round {round}, writer {w}"),
                &before,
                &after,
                &seen,
                &deleted_at,
                &base.limits,
                &conflicts,
            );
        }
        if !acted {
            break;
        }
        if round == 5 {
            run.fail("settle", "the writers do not settle in six rounds");
        }
    }
    let on_disk = snapshot(&run, &open());
    let [a, b] = [snapshot(&run, &writers[0]), snapshot(&run, &writers[1])];
    for (name, s) in [("A", &a), ("B", &b)] {
        let (mine, file) = (
            s.without_bin()
                .without_history_of(&s.entries.keys().cloned().collect()),
            on_disk
                .without_bin()
                .without_history_of(&on_disk.entries.keys().cloned().collect()),
        );
        if mine != file {
            run.fail(
                "stale-converge",
                &format!(
                    "{name} differs from the file after settling:\n  {}",
                    mine.diff(&file)
                ),
            );
        }
    }
    kdbx::set_test_clock(None);
}

#[test]
fn an_older_copy_of_the_file_loses_nothing_for_every_seed() {
    let seeds = env("KEEDEX_FUZZ_SEEDS", 60);
    let start = env("KEEDEX_FUZZ_START", 0);
    let max_ops = usize::try_from(env("KEEDEX_FUZZ_STEPS", 12)).unwrap();
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    template();
    let failures = std::sync::Mutex::new(Vec::<(u64, String)>::new());
    std::thread::scope(|scope| {
        for worker in 0..threads {
            let failures = &failures;
            scope.spawn(move || {
                let mut seed = start + worker as u64;
                while seed < start + seeds {
                    if let Err(panic) = std::panic::catch_unwind(|| run_stale_seed(seed, max_ops)) {
                        let message = panic
                            .downcast_ref::<String>()
                            .cloned()
                            .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                            .unwrap_or_default();
                        failures.lock().unwrap().push((seed, message));
                    }
                    kdbx::set_test_clock(None);
                    seed += threads as u64;
                }
            });
        }
    });
    let mut failures = failures.into_inner().unwrap();
    failures.sort();
    let mut classes: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for (seed, message) in &failures {
        let class = message
            .split(']')
            .next()
            .unwrap_or_default()
            .trim_start_matches('[')
            .to_owned();
        classes.entry(class).or_default().push(*seed);
    }
    eprintln!(
        "older copies, seeds {start}..{}: {} failed",
        start + seeds,
        failures.len()
    );
    for (class, seeds) in &classes {
        eprintln!(
            "  {class}: {} seeds, the first {:?}",
            seeds.len(),
            seeds.iter().take(10).collect::<Vec<_>>()
        );
    }
    if let Some((seed, message)) = failures.first() {
        panic!(
            "{} of {seeds} seeds failed; the first, seed {seed}:\n{message}",
            failures.len()
        );
    }
}
