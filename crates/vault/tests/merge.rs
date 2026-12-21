//! Merging the file on disk into the vault (KeePass's "synchronize"), through the public API.
//!
//! Two vaults are opened from one saved file and changed apart; one of them saves first and the
//! other one's `save()` then finds a file it does not know and merges it. Every scenario runs in
//! both directions (A saves first, then B merges, and the other way round), and the two final
//! files must hold the same content (convergence).
//!
//! **Time.** Timestamps have a resolution of one second, so the scenarios fix the clock of the
//! current thread (`kdbx::set_test_clock`, via [`harness::at`]): the base file is written at
//! second 1000, side A makes its edits at even seconds and side B at odd ones from 2000 on, and
//! the saves happen at 9000. A scenario that wants a tie says so.
//!
//! **KeePassXC.** The tests of the section "another client" run `keepassxc-cli`: where it is not
//! installed they print a conspicuous `SKIPPED` banner and pass, and with the environment
//! variable `KEEDEX_REQUIRE_KEEPASSXC=1` they fail instead.
//!
//! Nothing under `samples/` is written: samples are copied to a temporary directory. No network.

mod common;

use std::fs;

use common::AddSimple;
use harness::*;
use vault::{
    Credentials, EntryChanges, Error, Filter, HistoryLimits, NewEntry, NewGroup, SaveOptions,
    SaveOutcome, TotpChange, Vault,
};

mod harness {
    #![allow(dead_code)]

    use std::collections::{BTreeMap, HashSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU32, Ordering};

    use vault::{
        Credentials, EntryChanges, EntryId, FieldRef, Filter, GroupId, GroupNode, MergeSummary,
        SaveOutcome, Vault,
    };

    use crate::common;

    pub const PASSWORD: &str = "merge-test-password";
    /// The second the base file is written at.
    pub const BASE_T: i64 = 1000;
    /// The second the saves of a scenario happen at (after every edit).
    pub const SAVE_T: i64 = 9000;

    pub fn creds() -> Credentials {
        Credentials::password(PASSWORD)
    }

    /// Run `f` with the clock of the current thread fixed at `t`, then restore the system clock.
    pub fn at<R>(t: i64, f: impl FnOnce() -> R) -> R {
        kdbx::set_test_clock(Some(t));
        let result = f();
        kdbx::set_test_clock(None);
        result
    }

    /// The bytes of an empty database whose key derivation is cheap (that of a sample), written
    /// at second 100 so that its own timestamps are older than anything a scenario does.
    fn template() -> &'static [u8] {
        static TEMPLATE: OnceLock<Vec<u8>> = OnceLock::new();
        TEMPLATE.get_or_init(|| {
            let sample = common::samples().join("keepass2/keepassrs-kdbx41-aes.kdbx");
            let cheap = kdbx::open(
                &std::fs::read(&sample).unwrap(),
                &common::credentials(&sample),
            )
            .unwrap();
            at(100, || {
                let mut db = kdbx::new_database("Merge");
                db.config.kdf_config = cheap.config.kdf_config.clone();
                kdbx::save(&db, &creds()).unwrap()
            })
        })
    }

    /// Like [`base`], for a base that the vault's own operations cannot make (a file as another
    /// program writes it): `setup` edits the raw database at [`BASE_T`].
    pub fn base_raw(setup: impl FnOnce(&mut kdbx::Database)) -> Vec<u8> {
        let mut db = kdbx::open(template(), &creds()).unwrap();
        at(BASE_T, || setup(&mut db));
        kdbx::save(&db, &creds()).unwrap()
    }

    /// The items of the pool of a saved file: (bytes, protected), sorted.
    pub fn raw_pool(bytes: &[u8]) -> Vec<(Vec<u8>, bool)> {
        let db = kdbx::open(bytes, &creds()).unwrap();
        let mut items: Vec<_> = db
            .iter_all_attachments()
            .map(|a| (a.data.get().clone(), a.data.is_protected()))
            .collect();
        items.sort();
        items
    }

    /// Bytes that are not text, of the given length; different `seed`s give different bytes.
    pub fn blob(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| {
                u8::try_from(i % 251)
                    .unwrap()
                    .wrapping_mul(31)
                    .wrapping_add(seed)
            })
            .collect()
    }

    /// A directory under the system temp directory, removed on drop.
    pub struct TempDir(PathBuf);

    impl TempDir {
        pub fn new(tag: &str) -> Self {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "keedex-merge-{tag}-{}-{}-{nanos}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        pub fn path(&self) -> &Path {
            &self.0
        }

        pub fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        /// Names of everything in the directory except the lock files, sorted.
        pub fn names(&self) -> Vec<String> {
            let mut names: Vec<_> = fs::read_dir(&self.0)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| !n.ends_with(".lock"))
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    // ---- two vaults from one file ----------------------------------------------------------

    pub struct Pair {
        pub dir: TempDir,
        pub path: PathBuf,
        pub a: Vault,
        pub b: Vault,
    }

    /// The bytes of a base file: `setup` makes its content at [`BASE_T`].
    pub fn base(setup: impl FnOnce(&mut Vault)) -> Vec<u8> {
        let mut base = Vault::from_bytes(template(), &creds()).unwrap();
        at(BASE_T, || {
            setup(&mut base);
            base.to_bytes().unwrap()
        })
    }

    /// Write a base file to a new directory and open it twice.
    pub fn pair_from(base: &[u8]) -> Pair {
        let dir = TempDir::new("pair");
        let path = dir.join("db.kdbx");
        fs::write(&path, base).unwrap();
        let a = Vault::open(&path, &creds()).unwrap();
        let b = Vault::open(&path, &creds()).unwrap();
        Pair { dir, path, a, b }
    }

    pub fn pair(setup: impl FnOnce(&mut Vault)) -> Pair {
        pair_from(&base(setup))
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Side {
        A,
        B,
    }

    /// What one direction of a scenario left behind.
    pub struct Out {
        pub dir: TempDir,
        pub path: PathBuf,
        /// Which side saved first (the other one merged its file).
        pub first: Side,
        /// The vault that saved first.
        pub saver: Vault,
        /// The vault whose `save()` found the other one's file and merged it.
        pub merger: Vault,
        /// What the merging `save()` did.
        pub outcome: SaveOutcome,
        /// What the merging save merged (`Vault::last_merge` right after it); `None` when the
        /// file had not been changed (the side that saved first had nothing to write).
        pub merged: Option<MergeSummary>,
        /// The file on disk at the end, opened.
        pub disk: Vault,
    }

    impl Out {
        /// What the merge did; the scenario must have made one.
        pub fn summary(&self) -> &MergeSummary {
            self.merged
                .as_ref()
                .expect("the save found the other one's file and merged it")
        }
    }

    /// Run a scenario in one direction from a base file made with [`base`]: both sides edit
    /// (`edit_a`, `edit_b` set the clock themselves, with [`at`]), `first` saves, the other one
    /// saves and merges.
    pub fn run_from(
        base: &[u8],
        edit_a: impl FnOnce(&mut Vault),
        edit_b: impl FnOnce(&mut Vault),
        first: Side,
    ) -> Out {
        let Pair {
            dir,
            path,
            mut a,
            mut b,
        } = pair_from(base);
        edit_a(&mut a);
        edit_b(&mut b);
        let (mut saver, mut merger) = match first {
            Side::A => (a, b),
            Side::B => (b, a),
        };
        at(SAVE_T, || saver.save().unwrap());
        let outcome = at(SAVE_T + 1, || merger.save()).unwrap();
        let merged = merger.last_merge().cloned();
        let disk = Vault::open(&path, &creds()).unwrap();
        Out {
            dir,
            path,
            first,
            saver,
            merger,
            outcome,
            merged,
            disk,
        }
    }

    /// [`run_from`] with a base made here.
    pub fn run(
        setup: impl FnOnce(&mut Vault),
        edit_a: impl FnOnce(&mut Vault),
        edit_b: impl FnOnce(&mut Vault),
        first: Side,
    ) -> Out {
        run_from(&base(setup), edit_a, edit_b, first)
    }

    /// Run a scenario in both directions, check what must hold in every scenario (the merging
    /// vault is clean and equals the file it wrote; both final files have the same content;
    /// every pool is healthy) and return `(A saved first, B saved first)`.
    pub fn both(
        setup: impl Fn(&mut Vault),
        edit_a: impl Fn(&mut Vault),
        edit_b: impl Fn(&mut Vault),
    ) -> (Out, Out) {
        let (one, two) = both_unconverged(setup, edit_a, edit_b);
        assert_eq!(
            state(&one.disk).content(),
            state(&two.disk).content(),
            "the two directions did not converge"
        );
        (one, two)
    }

    /// [`both`] without the comparison of the two directions (for scenarios where the rules do
    /// not promise the same result either way, and the test says what it promises instead).
    pub fn both_unconverged(
        setup: impl Fn(&mut Vault),
        edit_a: impl Fn(&mut Vault),
        edit_b: impl Fn(&mut Vault),
    ) -> (Out, Out) {
        let base = base(setup);
        let one = run_from(&base, &edit_a, &edit_b, Side::A);
        let two = run_from(&base, &edit_a, &edit_b, Side::B);
        for out in [&one, &two] {
            assert!(!out.merger.is_dirty(), "{:?} first: still dirty", out.first);
            assert_eq!(
                state(&out.merger).content(),
                state(&out.disk).content(),
                "{:?} first: the merging vault differs from the file it wrote",
                out.first
            );
            assert_pool_healthy(&fs::read(&out.path).unwrap());
        }
        (one, two)
    }

    /// The pool of attachments of a saved file holds nothing that no entry or history version
    /// refers to, and no item twice.
    pub fn assert_pool_healthy(bytes: &[u8]) {
        let db = kdbx::open(bytes, &creds()).unwrap();
        let mut copy = db.clone();
        assert_eq!(
            copy.remove_unused_attachments(),
            0,
            "the pool holds unreferenced items"
        );
        let mut seen = HashSet::new();
        for attachment in db.iter_all_attachments() {
            assert!(
                seen.insert((
                    attachment.data.get().clone(),
                    attachment.data.is_protected()
                )),
                "the pool holds the same data twice"
            );
        }
    }

    /// How many items the pool of a saved file has.
    pub fn pool_size(bytes: &[u8]) -> usize {
        kdbx::open(bytes, &creds()).unwrap().num_attachments()
    }

    /// The current attachments of every entry of a saved file: (entry title, name, bytes,
    /// protected), sorted.
    pub fn raw_attachments(bytes: &[u8]) -> Vec<(String, String, Vec<u8>, bool)> {
        let db = kdbx::open(bytes, &creds()).unwrap();
        let mut out = Vec::new();
        for entry in db.iter_all_entries() {
            let title = entry.get("Title").unwrap_or_default().to_string();
            for (name, attachment) in entry.attachments_named() {
                out.push((
                    title.clone(),
                    name.to_string(),
                    attachment.data.get().clone(),
                    attachment.data.is_protected(),
                ));
            }
        }
        out.sort();
        out
    }

    // ---- reading a vault -------------------------------------------------------------------

    /// One version of an entry (the current one or a history version) as the public API shows it.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Ver {
        pub title: String,
        pub user: String,
        pub password: String,
        pub url: String,
        pub notes: String,
        pub attachments: Vec<(String, Vec<u8>)>,
        pub modified: Option<i64>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Snap {
        pub group: GroupId,
        pub current: Ver,
        /// Oldest first.
        pub history: Vec<Ver>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct State {
        pub entries: BTreeMap<EntryId, Snap>,
        /// Group id to (name, parent).
        pub groups: BTreeMap<GroupId, (String, Option<GroupId>)>,
        pub recycle_bin: Option<GroupId>,
        /// Per group: the entries and the subgroups in their order.
        pub order: Vec<(GroupId, Vec<EntryId>, Vec<GroupId>)>,
    }

    /// What two vaults must share to hold the same content, apart from the order, with ids
    /// replaced by names (entries added on both sides get ids of their own in every run): per
    /// entry its title, the name of its group and its versions; per group its name and the name
    /// of its parent; the name of the recycle bin. All sorted.
    pub type Content = (
        Vec<(String, String, Ver, Vec<Ver>)>,
        Vec<(String, Option<String>)>,
        Option<String>,
    );

    impl State {
        pub fn content(&self) -> Content {
            let name = |id: &GroupId| self.groups[id].0.clone();
            let mut entries: Vec<_> = self
                .entries
                .values()
                .map(|e| {
                    (
                        e.current.title.clone(),
                        name(&e.group),
                        e.current.clone(),
                        e.history.clone(),
                    )
                })
                .collect();
            entries.sort_by(|a, b| (&a.0, &a.1, &a.2.modified).cmp(&(&b.0, &b.1, &b.2.modified)));
            let mut groups: Vec<_> = self
                .groups
                .values()
                .map(|(n, parent)| (n.clone(), parent.as_ref().map(&name)))
                .collect();
            groups.sort();
            (entries, groups, self.recycle_bin.as_ref().map(&name))
        }
    }

    fn field(vault: &Vault, id: EntryId, which: &FieldRef) -> String {
        vault.reveal(id, which).unwrap().expose().to_string()
    }

    fn history_field(vault: &Vault, id: EntryId, index: u32, which: &FieldRef) -> String {
        vault
            .reveal_history(id, index, which)
            .unwrap()
            .expose()
            .to_string()
    }

    /// The current version of an entry.
    pub fn current(vault: &Vault, id: EntryId) -> Ver {
        let view = vault.entry(id).unwrap();
        Ver {
            title: field(vault, id, &FieldRef::Title),
            user: field(vault, id, &FieldRef::UserName),
            password: field(vault, id, &FieldRef::Password),
            url: field(vault, id, &FieldRef::Url),
            notes: field(vault, id, &FieldRef::Notes),
            attachments: view
                .attachments
                .iter()
                .map(|a| {
                    let data = vault.attachment(id, &a.name).unwrap();
                    assert_eq!(data.len(), a.size);
                    (a.name.clone(), data.expose().to_vec())
                })
                .collect(),
            modified: view.summary.modified,
        }
    }

    /// The history versions of an entry, oldest first.
    pub fn history(vault: &Vault, id: EntryId) -> Vec<Ver> {
        let view = vault.entry(id).unwrap();
        view.history
            .iter()
            .map(|h| Ver {
                title: field_or_title(vault, id, h.index, &h.title),
                user: history_field(vault, id, h.index, &FieldRef::UserName),
                password: history_field(vault, id, h.index, &FieldRef::Password),
                url: history_field(vault, id, h.index, &FieldRef::Url),
                notes: history_field(vault, id, h.index, &FieldRef::Notes),
                attachments: h
                    .attachments
                    .iter()
                    .map(|a| {
                        let data = vault.history_attachment(id, h.handle(), &a.name).unwrap();
                        assert_eq!(data.len(), a.size);
                        (a.name.clone(), data.expose().to_vec())
                    })
                    .collect(),
                modified: h.modified,
            })
            .collect()
    }

    fn field_or_title(vault: &Vault, id: EntryId, index: u32, shown: &str) -> String {
        if shown.is_empty() {
            history_field(vault, id, index, &FieldRef::Title)
        } else {
            shown.to_string()
        }
    }

    fn walk(vault: &Vault, node: &GroupNode, parent: Option<GroupId>, state: &mut State) {
        state.groups.insert(node.id, (node.name.clone(), parent));
        let entries = vault.entries(Filter::InGroup(node.id));
        for summary in &entries {
            state.entries.insert(
                summary.id,
                Snap {
                    group: node.id,
                    current: current(vault, summary.id),
                    history: history(vault, summary.id),
                },
            );
        }
        state.order.push((
            node.id,
            entries.iter().map(|e| e.id).collect(),
            node.children.iter().map(|c| c.id).collect(),
        ));
        for child in &node.children {
            walk(vault, child, Some(node.id), state);
        }
    }

    /// Everything the public API shows about the entries and the groups of a vault.
    pub fn state(vault: &Vault) -> State {
        let mut state = State {
            entries: BTreeMap::new(),
            groups: BTreeMap::new(),
            recycle_bin: vault.recycle_bin(),
            order: Vec::new(),
        };
        walk(vault, &vault.groups().root, None, &mut state);
        state
    }

    // ---- small things scenarios do ---------------------------------------------------------

    pub fn eid(vault: &Vault, title: &str) -> EntryId {
        common::entry_id(vault, title)
    }

    pub fn gid(vault: &Vault, name: &str) -> GroupId {
        common::group_id(vault, name)
    }

    pub fn root(vault: &Vault) -> GroupId {
        vault.groups().root.id
    }

    pub fn password(vault: &Vault, title: &str) -> String {
        field(vault, eid(vault, title), &FieldRef::Password)
    }

    /// The passwords of the history of an entry, oldest first.
    pub fn history_passwords(vault: &Vault, title: &str) -> Vec<String> {
        history(vault, eid(vault, title))
            .into_iter()
            .map(|v| v.password)
            .collect()
    }

    pub fn set_password(vault: &mut Vault, title: &str, password: &str) {
        let id = eid(vault, title);
        assert!(
            vault
                .update_entry(id, EntryChanges::new().with_password(password))
                .unwrap()
        );
    }

    /// The titles of the entries directly in a group, in order.
    pub fn titles_in(vault: &Vault, group: GroupId) -> Vec<String> {
        vault
            .entries(Filter::InGroup(group))
            .into_iter()
            .map(|e| e.title)
            .collect()
    }

    /// The titles of every entry in the database, recycle bin included, sorted.
    pub fn all_titles(vault: &Vault) -> Vec<String> {
        let mut titles: Vec<_> = vault
            .entries(Filter::InGroupDeep(root(vault)))
            .into_iter()
            .map(|e| e.title)
            .collect();
        titles.sort();
        titles
    }

    /// The group an entry is in.
    pub fn group_of(vault: &Vault, title: &str) -> GroupId {
        vault.entry(eid(vault, title)).unwrap().summary.group
    }

    /// How many groups (the root included) the tree holds, and how many of them are recycle
    /// bins. Counted by walking the tree from the root, so a group that is not reachable (a
    /// cycle) is not counted.
    pub fn count_groups(vault: &Vault) -> (usize, usize) {
        fn count(node: &GroupNode) -> (usize, usize) {
            node.children.iter().fold(
                (1, usize::from(node.is_recycle_bin)),
                |(total, bins), child| {
                    let (t, b) = count(child);
                    (total + t, bins + b)
                },
            )
        }
        count(&vault.groups().root)
    }

    pub fn is_clean_and_saved(outcome: SaveOutcome) -> bool {
        outcome == SaveOutcome::Saved
    }
}

// ---- 1. the same entry on both sides ---------------------------------------------------------

fn one_entry(vault: &mut Vault) {
    vault.add_simple("one", "user", "p0");
}

/// Rule: the newer version of an entry on both sides is the entry, the loser's current version
/// goes into the history, the histories are united (oldest first), and the entry is listed as a
/// conflict. Which side was merged decides whether the vault's version "stayed" or the file's
/// version "replaced" it.
#[test]
fn the_newer_edit_of_one_entry_wins_and_the_older_one_is_filed_in_its_history() {
    let (a_first, b_first) = both(
        one_entry,
        |v| at(2000, || set_password(v, "one", "pa")),
        |v| at(2001, || set_password(v, "one", "pb")),
    );
    for out in [&a_first, &b_first] {
        assert_eq!(password(&out.disk, "one"), "pb", "{:?} first", out.first);
        assert_eq!(history_passwords(&out.disk, "one"), ["p0", "pa"]);
        let times: Vec<_> = history(&out.disk, eid(&out.disk, "one"))
            .iter()
            .map(|v| v.modified)
            .collect();
        assert_eq!(times, [Some(1000), Some(2000)]);
        assert_eq!(out.summary().conflicts, [eid(&out.disk, "one")]);
        assert_eq!(out.summary().entries_added, 0);
        assert_eq!(out.summary().entries_deleted, 0);
    }
    // A saved first: B (newer) merged A's older file, so B's version stayed.
    assert_eq!(
        (
            a_first.summary().entries_kept,
            a_first.summary().entries_updated
        ),
        (1, 0)
    );
    // B saved first: A merged B's newer file, which replaced A's version.
    assert_eq!(
        (
            b_first.summary().entries_kept,
            b_first.summary().entries_updated
        ),
        (0, 1)
    );
}

/// Rule: the unit is the entry, not the field. A changed the user name, B the notes: the newer
/// entry (B's) is the whole entry now, A's user name change lives in the history only, and the
/// entry is a conflict.
#[test]
fn changes_to_different_fields_are_not_combined_the_loser_lives_in_history() {
    let (a_first, b_first) = both(
        one_entry,
        |v| {
            at(2000, || {
                let id = eid(v, "one");
                v.update_entry(id, EntryChanges::new().with_user_name("user-of-a"))
                    .unwrap();
            })
        },
        |v| {
            at(2001, || {
                let id = eid(v, "one");
                v.update_entry(id, EntryChanges::new().with_notes("notes of b"))
                    .unwrap();
            })
        },
    );
    for out in [&a_first, &b_first] {
        let id = eid(&out.disk, "one");
        let now = current(&out.disk, id);
        assert_eq!(now.notes, "notes of b");
        assert_eq!(now.user, "user", "A's change is not in the current entry");
        let history = history(&out.disk, id);
        assert_eq!(history.len(), 2);
        assert_eq!(
            (history[0].user.as_str(), history[0].notes.as_str()),
            ("user", "")
        );
        assert_eq!(
            (history[1].user.as_str(), history[1].notes.as_str()),
            ("user-of-a", "")
        );
        assert_eq!(out.summary().conflicts, [id]);
    }
}

/// Rule: an entry that only one side changed is not a conflict: the changed version is the
/// entry (a fast-forward), the history has what the changing side had.
#[test]
fn an_entry_changed_on_one_side_only_is_updated_without_a_conflict() {
    let (a_first, b_first) = both(
        one_entry,
        |v| at(2000, || set_password(v, "one", "pa")),
        |_| {},
    );
    for out in [&a_first, &b_first] {
        assert_eq!(password(&out.disk, "one"), "pa");
        assert_eq!(history_passwords(&out.disk, "one"), ["p0"]);
    }
    // B had nothing to say and merged A's file: it was updated, not in conflict.
    assert!(a_first.summary().conflicts.is_empty());
    assert_eq!(a_first.summary().entries_updated, 1);
    assert_eq!(a_first.outcome, SaveOutcome::NothingToSave);
    // B had nothing to write: the file did not change, so A had nothing to merge.
    assert!(b_first.merged.is_none());
    assert_eq!(b_first.outcome, SaveOutcome::Saved);
}

/// Rule: equal times, different content: the vault's version (memory) stays and the disk's goes
/// to the history.
#[test]
fn equal_times_keep_the_memory_version_and_file_the_disks() {
    // both edit at second 2000: a tie
    let setup = one_entry;
    let edit_a = |v: &mut Vault| at(2000, || set_password(v, "one", "pa"));
    let edit_b = |v: &mut Vault| at(2000, || set_password(v, "one", "pb"));
    let a_first = run(setup, edit_a, edit_b, Side::A);
    // B merged A's file: memory (B) stays
    assert_eq!(password(&a_first.disk, "one"), "pb");
    assert_eq!(history_passwords(&a_first.disk, "one"), ["p0", "pa"]);
    assert_eq!(a_first.summary().entries_kept, 1);
    assert_eq!(a_first.summary().conflicts.len(), 1);

    let b_first = run(setup, edit_a, edit_b, Side::B);
    // A merged B's file: memory (A) stays
    assert_eq!(password(&b_first.disk, "one"), "pa");
    assert_eq!(history_passwords(&b_first.disk, "one"), ["p0", "pb"]);
    assert_eq!(b_first.summary().entries_kept, 1);
}

// ---- 2. entries added on both sides ------------------------------------------------------------

/// Rule: entries added on both sides are all kept; the order is memory's own first, then what is
/// new from the disk in the disk's order.
#[test]
fn entries_added_on_both_sides_are_kept_memory_first_then_the_disks() {
    let (a_first, b_first) = both(
        one_entry,
        |v| {
            at(2000, || {
                v.add_simple("a1", "u", "x");
                v.add_simple("a2", "u", "x");
            })
        },
        |v| {
            at(2001, || {
                v.add_simple("b1", "u", "x");
            })
        },
    );
    let root_id = root(&a_first.disk);
    // A saved first, B merged: B's own entries first, then A's new ones in A's order.
    assert_eq!(
        titles_in(&a_first.disk, root_id),
        ["one", "b1", "a1", "a2"],
        "A saved first"
    );
    // B saved first, A merged.
    assert_eq!(
        titles_in(&b_first.disk, root_id),
        ["one", "a1", "a2", "b1"],
        "B saved first"
    );
    for out in [&a_first, &b_first] {
        assert_eq!(all_titles(&out.disk), ["a1", "a2", "b1", "one"]);
    }
    assert_eq!(a_first.summary().entries_added, 2);
    assert_eq!(b_first.summary().entries_added, 1);
    assert!(a_first.summary().conflicts.is_empty() && b_first.summary().conflicts.is_empty());
}

/// Rule: a group added on one side comes with the entries in it, and the entries added in an
/// existing group on the other side join it.
#[test]
fn groups_and_entries_added_on_both_sides_are_united() {
    let (a_first, b_first) = both(
        |v| {
            let root = root(v);
            v.add_group(root, NewGroup::new("Shared")).unwrap();
        },
        |v| {
            at(2000, || {
                let root = root(v);
                let new = v.add_group(root, NewGroup::new("OnlyA")).unwrap();
                v.add_entry(new, NewEntry::new("in-only-a")).unwrap();
                let shared = gid(v, "Shared");
                v.add_entry(shared, NewEntry::new("a-in-shared")).unwrap();
            })
        },
        |v| {
            at(2001, || {
                let shared = gid(v, "Shared");
                v.add_entry(shared, NewEntry::new("b-in-shared")).unwrap();
            })
        },
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        let shared = gid(disk, "Shared");
        let mut in_shared = titles_in(disk, shared);
        in_shared.sort();
        assert_eq!(in_shared, ["a-in-shared", "b-in-shared"]);
        assert_eq!(group_of(disk, "in-only-a"), gid(disk, "OnlyA"));
    }
    assert_eq!(a_first.summary().groups_added, 1);
    assert_eq!(a_first.summary().entries_added, 2);
    assert_eq!(b_first.summary().groups_added, 0);
    assert_eq!(b_first.summary().entries_added, 1);
}

// ---- 3. deletions ----------------------------------------------------------------------------------

fn two_entries(vault: &mut Vault) {
    vault.add_simple("one", "user", "p0");
    vault.add_simple("two", "user", "p0");
}

/// Rule: an entry deleted on one side and edited later on the other side survives, with the
/// edit; the deletion record is older than the entry's last change.
#[test]
fn an_entry_edited_after_its_deletion_survives() {
    let (a_first, b_first) = both(
        two_entries,
        |v| {
            at(2000, || {
                let id = eid(v, "one");
                v.delete_entry_permanently(id).unwrap();
            })
        },
        |v| at(2001, || set_password(v, "one", "edited")),
    );
    for out in [&a_first, &b_first] {
        assert_eq!(
            all_titles(&out.disk),
            ["one", "two"],
            "{:?} first",
            out.first
        );
        assert_eq!(password(&out.disk, "one"), "edited");
    }
}

/// Rule: an entry edited on one side and deleted later on the other is deleted (the deletion is
/// not older than the entry's last change).
#[test]
fn an_entry_deleted_after_its_last_edit_is_deleted() {
    let (a_first, b_first) = both(
        two_entries,
        |v| {
            at(2002, || {
                let id = eid(v, "one");
                v.delete_entry_permanently(id).unwrap();
            })
        },
        |v| at(2001, || set_password(v, "one", "edited")),
    );
    for out in [&a_first, &b_first] {
        assert_eq!(all_titles(&out.disk), ["two"], "{:?} first", out.first);
    }
    // A saved first: B merged A's file and applied the deletion it holds.
    assert_eq!(a_first.summary().entries_deleted, 1);
    // B saved first: A's deletion record is newer than the entry of B's file.
    assert!(b_first.summary().conflicts.is_empty());
}

/// Rule: an entry deleted on one side and untouched on the other is deleted.
#[test]
fn an_entry_deleted_on_one_side_only_is_deleted() {
    let (a_first, b_first) = both(
        two_entries,
        |v| {
            at(2000, || {
                let id = eid(v, "two");
                v.delete_entry_permanently(id).unwrap();
            })
        },
        |_| {},
    );
    for out in [&a_first, &b_first] {
        assert_eq!(all_titles(&out.disk), ["one"]);
    }
    assert_eq!(a_first.summary().entries_deleted, 1);
    assert_eq!(a_first.outcome, SaveOutcome::NothingToSave);
}

/// Rule: groups are deleted only when empty after the merge: A deleted a group, B added an entry
/// in it meanwhile, so the group stays with that entry.
#[test]
fn a_group_deleted_on_one_side_stays_when_the_other_added_an_entry_in_it() {
    let (a_first, b_first) = both(
        |v| {
            let root = root(v);
            v.add_group(root, NewGroup::new("Doomed")).unwrap();
        },
        |v| {
            at(2000, || {
                let id = gid(v, "Doomed");
                v.delete_group_permanently(id).unwrap();
            })
        },
        |v| {
            at(2001, || {
                let id = gid(v, "Doomed");
                v.add_entry(id, NewEntry::new("late arrival")).unwrap();
            })
        },
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        assert_eq!(group_of(disk, "late arrival"), gid(disk, "Doomed"));
    }
}

/// Rule: a group that is empty after the merge and that the other side deleted (not older than
/// its last change) is deleted.
#[test]
fn an_empty_group_deleted_on_one_side_is_deleted() {
    let (a_first, b_first) = both(
        |v| {
            let root = root(v);
            v.add_group(root, NewGroup::new("Doomed")).unwrap();
            v.add_group(root, NewGroup::new("Kept")).unwrap();
        },
        |v| {
            at(2000, || {
                let id = gid(v, "Doomed");
                v.delete_group_permanently(id).unwrap();
            })
        },
        |_| {},
    );
    for out in [&a_first, &b_first] {
        let tree = out.disk.groups();
        let names: Vec<_> = tree.root.children.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, ["Kept"], "{:?} first", out.first);
    }
    assert_eq!(a_first.summary().groups_deleted, 1);
}

// ---- 4. moves -----------------------------------------------------------------------------------

fn entry_and_two_groups(vault: &mut Vault) {
    let root = root(vault);
    vault.add_group(root, NewGroup::new("G1")).unwrap();
    vault.add_group(root, NewGroup::new("G2")).unwrap();
    vault.add_simple("one", "user", "p0");
    vault.add_simple("two", "user", "p0");
}

/// Rule: the newer move decides the parent, and the edit that is newer than the (time-bumping)
/// move is the entry's content: A moved the entry, B edited it later.
#[test]
fn a_move_and_a_later_edit_on_the_other_side_are_both_kept() {
    let (a_first, b_first) = both(
        entry_and_two_groups,
        |v| {
            at(2000, || {
                let (id, to) = (eid(v, "one"), gid(v, "G1"));
                v.move_entry(id, to).unwrap();
            })
        },
        |v| at(2001, || set_password(v, "one", "edited")),
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        assert_eq!(
            group_of(disk, "one"),
            gid(disk, "G1"),
            "{:?} first",
            out.first
        );
        assert_eq!(password(disk, "one"), "edited");
        // whatever was filed, no version holds the edit, and nothing else was invented
        assert!(
            history_passwords(disk, "one").iter().all(|p| p == "p0"),
            "{:?}",
            history_passwords(disk, "one")
        );
    }
}

/// Rule (known limit): a move bumps the modification time of an entry, so a move that is later
/// than an edit on the other side wins the whole entry and the edit goes to the history.
#[test]
fn a_move_later_than_an_edit_puts_the_edit_in_the_history() {
    let (a_first, b_first) = both(
        entry_and_two_groups,
        |v| {
            at(2002, || {
                let (id, to) = (eid(v, "one"), gid(v, "G1"));
                v.move_entry(id, to).unwrap();
            })
        },
        |v| at(2001, || set_password(v, "one", "edited")),
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        assert_eq!(
            group_of(disk, "one"),
            gid(disk, "G1"),
            "{:?} first",
            out.first
        );
        assert_eq!(
            password(disk, "one"),
            "p0",
            "the moved version is the entry"
        );
        assert!(history_passwords(disk, "one").contains(&"edited".to_string()));
        assert_eq!(out.summary().conflicts, [eid(disk, "one")]);
    }
}

/// Rule: when both sides move the same entry, the later move decides.
#[test]
fn the_later_of_two_moves_of_one_entry_decides() {
    let (a_first, b_first) = both(
        entry_and_two_groups,
        |v| {
            at(2000, || {
                let (id, to) = (eid(v, "one"), gid(v, "G1"));
                v.move_entry(id, to).unwrap();
            })
        },
        |v| {
            at(2001, || {
                let (id, to) = (eid(v, "one"), gid(v, "G2"));
                v.move_entry(id, to).unwrap();
            })
        },
    );
    for out in [&a_first, &b_first] {
        assert_eq!(
            group_of(&out.disk, "one"),
            gid(&out.disk, "G2"),
            "{:?} first",
            out.first
        );
    }
}

/// Rule: an entry that only moved on the other side is moved here too, and counted as a move.
#[test]
fn a_move_on_one_side_only_moves_the_entry_and_is_counted() {
    let (a_first, b_first) = both(
        entry_and_two_groups,
        |v| {
            at(2000, || {
                let (id, to) = (eid(v, "one"), gid(v, "G1"));
                v.move_entry(id, to).unwrap();
            })
        },
        |v| at(2001, || set_password(v, "two", "edited")),
    );
    for out in [&a_first, &b_first] {
        assert_eq!(group_of(&out.disk, "one"), gid(&out.disk, "G1"));
        assert_eq!(password(&out.disk, "two"), "edited");
        assert!(out.summary().conflicts.is_empty());
    }
    assert_eq!(a_first.summary().entries_moved, 1);
}

fn delete_g1_on_a_move_into_g1_on_b() -> (impl Fn(&mut Vault), impl Fn(&mut Vault)) {
    (
        |v: &mut Vault| {
            at(2000, || {
                let id = gid(v, "G1");
                v.delete_group_permanently(id).unwrap();
            })
        },
        |v: &mut Vault| {
            at(2001, || {
                let (id, to) = (eid(v, "one"), gid(v, "G1"));
                v.move_entry(id, to).unwrap();
            })
        },
    )
}

/// Rule: a move into a group the other side deleted never loses the entry (nor the other
/// entries), whichever way it goes: the entry is in the database after the merge, in a valid
/// tree, with its newer content, and either in the group (which then stays, since a group is
/// deleted only when empty) or in the group the fallback chose.
#[test]
fn a_move_into_a_group_the_other_side_deleted_loses_nothing() {
    let (delete_g1, move_into_g1) = delete_g1_on_a_move_into_g1_on_b();
    let (a_first, b_first) = both_unconverged(entry_and_two_groups, delete_g1, move_into_g1);
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        assert_eq!(all_titles(disk), ["one", "two"], "{:?} first", out.first);
        assert_eq!(current(disk, eid(disk, "one")).modified, Some(2001));
        // the tree is a tree: G2 is there, and G1 is there if and only if it holds the entry
        let (groups, bins) = count_groups(disk);
        assert_eq!(bins, 0);
        let g1_survives = groups == 3;
        assert_eq!(
            g1_survives,
            group_of(disk, "one") != root(disk),
            "{:?} first: the entry is in G1 exactly when G1 is still there",
            out.first
        );
    }
}

/// Rule: both directions converge. A group deleted on one side and an entry moved into it on the
/// other: when A merges B's file, the move cannot be followed (G1 is gone in A) and the entry
/// stays in the root while G1 is deleted; when B merges A's file, G1 stays because it holds the
/// entry. The two files then differ for good (each side keeps its own picture, and a later
/// merge in either direction does not change it).
#[test]
fn a_move_into_a_group_the_other_side_deleted_converges() {
    let (delete_g1, move_into_g1) = delete_g1_on_a_move_into_g1_on_b();
    both(entry_and_two_groups, delete_g1, move_into_g1);
}

/// Rule: group cycles never happen and nothing is lost. A moves G1 into G2, B moves G2 into G1;
/// the older move (A's) is undone.
#[test]
fn two_moves_that_would_make_a_group_cycle_are_resolved_without_loss() {
    let setup = |v: &mut Vault| {
        let root = root(v);
        let g1 = v.add_group(root, NewGroup::new("G1")).unwrap();
        let g2 = v.add_group(root, NewGroup::new("G2")).unwrap();
        v.add_entry(g1, NewEntry::new("in-g1")).unwrap();
        v.add_entry(g2, NewEntry::new("in-g2")).unwrap();
    };
    let (a_first, b_first) = both(
        setup,
        |v| {
            at(2000, || {
                let (g1, g2) = (gid(v, "G1"), gid(v, "G2"));
                v.move_group(g1, g2).unwrap();
            })
        },
        |v| {
            at(2001, || {
                let (g1, g2) = (gid(v, "G1"), gid(v, "G2"));
                v.move_group(g2, g1).unwrap();
            })
        },
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        // every group is reachable from the root: no cycle cut anything off
        assert_eq!(count_groups(disk).0, 3, "{:?} first", out.first);
        assert_eq!(all_titles(disk), ["in-g1", "in-g2"]);
        assert_eq!(group_of(disk, "in-g1"), gid(disk, "G1"));
        assert_eq!(group_of(disk, "in-g2"), gid(disk, "G2"));
        // B's later move stands: G2 is inside G1, which is back below the root
        let tree = disk.groups();
        assert_eq!(tree.root.children.len(), 1, "{:?} first", out.first);
        assert_eq!(tree.root.children[0].name, "G1");
        assert_eq!(tree.root.children[0].children[0].name, "G2");
    }
}

/// Rule: the newer move of a group decides its parent.
#[test]
fn the_newer_move_of_a_group_decides_its_parent() {
    let setup = |v: &mut Vault| {
        let root = root(v);
        v.add_group(root, NewGroup::new("Movable")).unwrap();
        v.add_group(root, NewGroup::new("P1")).unwrap();
        v.add_group(root, NewGroup::new("P2")).unwrap();
    };
    let (a_first, b_first) = both(
        setup,
        |v| {
            at(2000, || {
                let (g, to) = (gid(v, "Movable"), gid(v, "P1"));
                v.move_group(g, to).unwrap();
            })
        },
        |v| {
            at(2001, || {
                let (g, to) = (gid(v, "Movable"), gid(v, "P2"));
                v.move_group(g, to).unwrap();
            })
        },
    );
    for out in [&a_first, &b_first] {
        let view = out.disk.group(gid(&out.disk, "Movable")).unwrap();
        assert_eq!(view.path, ["P2", "Movable"], "{:?} first", out.first);
    }
    assert_eq!(
        a_first.summary().groups_moved,
        0,
        "B's own move is the newer one"
    );
    assert_eq!(b_first.summary().groups_moved, 1, "A took B's newer move");
}

// ---- 5. the recycle bin ---------------------------------------------------------------------------

/// Rule: both sides created a recycle bin (a deletion each, with no bin in the base): the result
/// holds at most one group that is the recycle bin, and both deleted entries are still there.
#[test]
fn two_recycle_bins_end_as_one_and_lose_no_entry() {
    let (a_first, b_first) = both(
        two_entries,
        |v| {
            at(2000, || {
                let id = eid(v, "one");
                v.delete_entry(id).unwrap();
            })
        },
        |v| {
            at(2001, || {
                let id = eid(v, "two");
                v.delete_entry(id).unwrap();
            })
        },
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        let (_, bins) = count_groups(disk);
        assert_eq!(bins, 1, "{:?} first", out.first);
        assert!(disk.recycle_bin().is_some());
        assert_eq!(all_titles(disk), ["one", "two"]);
        // `Filter::All` hides the recycled ones: at least the one in the real bin is hidden
        assert!(disk.entries(Filter::All).len() <= 1);
    }
}

/// Rule: the entries of the kept recycle bin stay recycled, and the one bin holds what both
/// sides recycled when only one side created the bin.
#[test]
fn entries_recycled_on_both_sides_into_one_bin_are_all_in_it() {
    let setup = |v: &mut Vault| {
        two_entries(v);
        v.add_simple("three", "user", "p0");
        // the bin exists in the base, holding one entry
        let id = eid(v, "three");
        v.delete_entry(id).unwrap();
    };
    let (a_first, b_first) = both(
        setup,
        |v| {
            at(2000, || {
                let id = eid(v, "one");
                v.delete_entry(id).unwrap();
            })
        },
        |v| {
            at(2001, || {
                let id = eid(v, "two");
                v.delete_entry(id).unwrap();
            })
        },
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        let bin = disk.recycle_bin().unwrap();
        let mut in_bin = titles_in(disk, bin);
        in_bin.sort();
        assert_eq!(in_bin, ["one", "three", "two"], "{:?} first", out.first);
        assert!(disk.entries(Filter::All).is_empty());
        assert_eq!(count_groups(disk).1, 1);
    }
}

/// Rule: the recycle bin was emptied on one side (permanent deletion records), nothing happened
/// to its entry on the other: the entry is gone.
#[test]
fn an_entry_deleted_for_good_from_the_bin_on_one_side_is_gone() {
    let setup = |v: &mut Vault| {
        two_entries(v);
        let id = eid(v, "one");
        v.delete_entry(id).unwrap();
    };
    let (a_first, b_first) = both(
        setup,
        |v| {
            at(2000, || {
                assert_eq!(v.empty_recycle_bin(), 1);
            })
        },
        |v| at(2001, || set_password(v, "two", "other-edit")),
    );
    for out in [&a_first, &b_first] {
        assert_eq!(all_titles(&out.disk), ["two"], "{:?} first", out.first);
        assert_eq!(password(&out.disk, "two"), "other-edit");
        assert!(out.disk.recycle_bin().is_some(), "the bin itself stays");
    }
    assert_eq!(a_first.summary().entries_deleted, 1);
}

/// Rule: the bin was emptied on one side, but the other side edited the recycled entry later:
/// it survives (in the bin) with the edit.
#[test]
fn a_recycled_entry_edited_after_the_bin_was_emptied_survives_in_the_bin() {
    let setup = |v: &mut Vault| {
        two_entries(v);
        let id = eid(v, "one");
        v.delete_entry(id).unwrap();
    };
    let (a_first, b_first) = both(
        setup,
        |v| at(2000, || assert_eq!(v.empty_recycle_bin(), 1)),
        |v| at(2001, || set_password(v, "one", "rescued")),
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        assert_eq!(all_titles(disk), ["one", "two"], "{:?} first", out.first);
        assert_eq!(password(disk, "one"), "rescued");
        assert_eq!(Some(group_of(disk, "one")), disk.recycle_bin());
    }
}

/// Rule: an entry recycled on one side and edited later on the other stays in the bin with the
/// edit (the edit is newer than the time the move set).
#[test]
fn an_entry_recycled_on_one_side_and_edited_later_on_the_other_is_recycled_and_edited() {
    let (a_first, b_first) = both(
        two_entries,
        |v| {
            at(2000, || {
                let id = eid(v, "one");
                v.delete_entry(id).unwrap();
            })
        },
        |v| at(2001, || set_password(v, "one", "edited")),
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        assert_eq!(
            Some(group_of(disk, "one")),
            disk.recycle_bin(),
            "{:?} first",
            out.first
        );
        assert_eq!(password(disk, "one"), "edited");
        assert_eq!(count_groups(disk).1, 1);
    }
}

/// Rule: an entry edited on one side and recycled later on the other: the move's version is the
/// entry, it is in the bin, and the edit is in its history.
#[test]
fn an_entry_edited_and_then_recycled_on_the_other_side_is_recycled() {
    let (a_first, b_first) = both(
        two_entries,
        |v| {
            at(2002, || {
                let id = eid(v, "one");
                v.delete_entry(id).unwrap();
            })
        },
        |v| at(2001, || set_password(v, "one", "edited")),
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        assert_eq!(
            Some(group_of(disk, "one")),
            disk.recycle_bin(),
            "{:?} first",
            out.first
        );
        assert!(history_passwords(disk, "one").contains(&"edited".to_string()));
    }
}

/// Rule: the "recycle bin on" setting follows its own timestamp.
#[test]
fn the_recycle_bin_setting_follows_the_newer_change() {
    let (a_first, b_first) = both(
        |_| {},
        |v| at(2000, || assert!(v.set_recycle_bin_enabled(false))),
        |_| {},
    );
    for out in [&a_first, &b_first] {
        assert!(!out.disk.recycle_bin_enabled(), "{:?} first", out.first);
    }
    // B switched it off later than A switched it on again
    let (a_first, b_first) = both(
        |v| {
            v.set_recycle_bin_enabled(false);
        },
        |v| at(2000, || assert!(v.set_recycle_bin_enabled(true))),
        |v| at(2001, || assert!(v.set_recycle_bin_enabled(true))),
    );
    for out in [&a_first, &b_first] {
        assert!(out.disk.recycle_bin_enabled());
    }
}

// ---- 6. history limits ------------------------------------------------------------------------

fn limited_entry(limit: u32) -> impl Fn(&mut Vault) {
    move |vault: &mut Vault| {
        vault.set_history_limits(HistoryLimits::new(Some(limit), None));
        vault.add_simple("one", "user", "p0");
    }
}

/// Rule: with a history limit of 0 the loser's version is filed nowhere; the conflict in the
/// summary of the merge is the only trace of it.
#[test]
fn with_a_history_limit_of_zero_the_loser_vanishes_and_only_the_conflict_remains() {
    let (a_first, b_first) = both(
        limited_entry(0),
        |v| at(2000, || set_password(v, "one", "pa")),
        |v| at(2001, || set_password(v, "one", "pb")),
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        let id = eid(disk, "one");
        assert_eq!(password(disk, "one"), "pb", "{:?} first", out.first);
        assert!(history(disk, id).is_empty(), "nothing is filed");
        // the loser's password is nowhere in the database
        let state = state(disk);
        let snap = &state.entries[&id];
        assert!(
            snap.history
                .iter()
                .chain([&snap.current])
                .all(|v| v.password != "pa")
        );
        // the trace: the summary of the merge that the saving vault still holds
        let last = out.merger.last_merge().expect("the merge is remembered");
        assert_eq!(last.conflicts, [id]);
    }
}

/// Rule: with a limit of 1 the union of the histories is cut to the newest version, which is the
/// filed loser.
#[test]
fn with_a_history_limit_of_one_only_the_filed_loser_is_left() {
    let (a_first, b_first) = both(
        limited_entry(1),
        |v| at(2000, || set_password(v, "one", "pa")),
        |v| at(2001, || set_password(v, "one", "pb")),
    );
    for out in [&a_first, &b_first] {
        assert_eq!(password(&out.disk, "one"), "pb");
        assert_eq!(
            history_passwords(&out.disk, "one"),
            ["pa"],
            "{:?} first",
            out.first
        );
    }
}

/// Rule: the history limit is applied after the histories are united, and the oldest versions
/// go: A made three edits and B two, the union is five versions, the limit 3 keeps the newest
/// three, in time order, whichever side they come from.
#[test]
fn a_history_limit_of_three_is_applied_to_the_union_and_keeps_the_newest() {
    let (a_first, b_first) = both(
        limited_entry(3),
        |v| {
            for (t, p) in [(2000, "pa1"), (2002, "pa2"), (2004, "pa3")] {
                at(t, || set_password(v, "one", p));
            }
        },
        |v| {
            for (t, p) in [(2001, "pb1"), (2003, "pb2")] {
                at(t, || set_password(v, "one", p));
            }
        },
    );
    for out in [&a_first, &b_first] {
        assert_eq!(password(&out.disk, "one"), "pa3", "{:?} first", out.first);
        assert_eq!(history_passwords(&out.disk, "one"), ["pb1", "pa2", "pb2"]);
        let times: Vec<_> = history(&out.disk, eid(&out.disk, "one"))
            .iter()
            .map(|v| v.modified)
            .collect();
        assert_eq!(times, [Some(2001), Some(2002), Some(2003)]);
    }
}

/// Rule: histories are united without duplicates: the version both sides inherited from the base
/// is in the history once.
#[test]
fn united_histories_have_no_duplicates() {
    let (a_first, b_first) = both(
        |v| {
            v.add_simple("one", "user", "p0");
            set_password(v, "one", "p1");
        },
        |v| at(2000, || set_password(v, "one", "pa")),
        |v| at(2001, || set_password(v, "one", "pb")),
    );
    for out in [&a_first, &b_first] {
        // the base had p0 in its history, p1 as the current one
        assert_eq!(
            history_passwords(&out.disk, "one"),
            ["p0", "p1", "pa"],
            "{:?} first",
            out.first
        );
    }
}

// ---- 7. attachments -----------------------------------------------------------------------------

/// A list of attachments (name, bytes) whose `Debug` shows names, lengths and a checksum instead
/// of the bytes, so that a failing comparison stays readable; equality is byte for byte.
#[derive(PartialEq, Eq)]
struct Files(Vec<(String, Vec<u8>)>);

impl std::fmt::Debug for Files {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut list = f.debug_list();
        for (name, data) in &self.0 {
            let sum = data.iter().fold(0u64, |s, b| {
                s.wrapping_mul(1_099_511_628_211)
                    .wrapping_add(u64::from(*b))
            });
            list.entry(&format_args!(
                "{name}: {} bytes, checksum {sum:x}",
                data.len()
            ));
        }
        list.finish()
    }
}

fn files<const N: usize>(list: [(&str, &[u8]); N]) -> Files {
    Files(
        list.iter()
            .map(|(n, d)| (n.to_string(), d.to_vec()))
            .collect(),
    )
}

fn attachments_of(version: &Ver) -> Files {
    Files(version.attachments.clone())
}

/// Forget the history of an entry made while the base was built, so that a test's histories
/// hold only what the sides did.
fn without_history(vault: &mut Vault, title: &str) {
    let id = eid(vault, title);
    vault.clear_history(id).unwrap();
}

fn entry_with_base_file(vault: &mut Vault) {
    let id = vault.add_simple("doc", "user", "p0");
    vault
        .add_attachment(id, "base.txt", b"base text\r\nline two")
        .unwrap();
    without_history(vault, "doc");
}

/// Rule: attachments added to one entry on both sides: the newer entry is the entry, and the
/// other side's version, with its own attachment, is filed in the history, byte for byte.
#[test]
fn attachments_added_on_both_sides_of_one_entry_are_exact_in_the_current_version_and_the_history() {
    let (a_data, b_data) = (blob(1, 3000), blob(2, 70_000));
    let (a_first, b_first) = both(
        entry_with_base_file,
        |v| {
            at(2000, || {
                let id = eid(v, "doc");
                v.add_attachment(id, "a.bin", &blob(1, 3000)).unwrap();
            })
        },
        |v| {
            at(2001, || {
                let id = eid(v, "doc");
                v.add_attachment(id, "b.bin", &blob(2, 70_000)).unwrap();
            })
        },
    );
    for out in [&a_first, &b_first] {
        let id = eid(&out.disk, "doc");
        let now = current(&out.disk, id);
        assert_eq!(
            attachments_of(&now),
            files([
                ("base.txt", &b"base text\r\nline two"[..]),
                ("b.bin", &b_data[..])
            ]),
            "{:?} first",
            out.first
        );
        let history = history(&out.disk, id);
        assert_eq!(history.len(), 2);
        assert_eq!(
            attachments_of(&history[0]),
            files([("base.txt", &b"base text\r\nline two"[..])])
        );
        assert_eq!(
            attachments_of(&history[1]),
            files([
                ("base.txt", &b"base text\r\nline two"[..]),
                ("a.bin", &a_data[..])
            ])
        );
        // base text, a.bin, b.bin: nothing else in the file
        assert_eq!(pool_size(&fs::read(&out.path).unwrap()), 3);
    }
}

/// Rule: an attachment replaced on both sides: the newer replacement is current, every older
/// version (the base's and the loser's) is in the history with its own bytes.
#[test]
fn an_attachment_replaced_on_both_sides_keeps_every_version_exact() {
    let setup = |v: &mut Vault| {
        let id = v.add_simple("doc", "user", "p0");
        v.add_attachment(id, "f.bin", &blob(0, 300)).unwrap();
        without_history(v, "doc");
    };
    let (a_first, b_first) = both(
        setup,
        |v| {
            at(2000, || {
                let id = eid(v, "doc");
                assert!(v.replace_attachment(id, "f.bin", &blob(10, 4000)).unwrap());
            })
        },
        |v| {
            at(2001, || {
                let id = eid(v, "doc");
                assert!(v.replace_attachment(id, "f.bin", &blob(20, 5000)).unwrap());
            })
        },
    );
    for out in [&a_first, &b_first] {
        let id = eid(&out.disk, "doc");
        assert_eq!(
            attachments_of(&current(&out.disk, id)),
            files([("f.bin", &blob(20, 5000)[..])]),
            "{:?} first",
            out.first
        );
        let history = history(&out.disk, id);
        assert_eq!(history.len(), 2);
        assert_eq!(
            attachments_of(&history[0]),
            files([("f.bin", &blob(0, 300)[..])])
        );
        assert_eq!(
            attachments_of(&history[1]),
            files([("f.bin", &blob(10, 4000)[..])])
        );
        assert_eq!(pool_size(&fs::read(&out.path).unwrap()), 3);
    }
}

/// Rule: an attachment removed on one side and the entry edited on the other: whichever version
/// is newer is the entry; the other one, with or without the attachment, is in the history.
#[test]
fn an_attachment_removed_on_one_side_follows_the_newer_version_of_the_entry() {
    let setup = |v: &mut Vault| {
        let id = v.add_simple("doc", "user", "p0");
        v.add_attachment(id, "a.txt", b"text a").unwrap();
        v.add_attachment(id, "b.txt", &blob(5, 2000)).unwrap();
        without_history(v, "doc");
    };
    let remove_a = |t: i64| {
        move |v: &mut Vault| {
            at(t, || {
                let id = eid(v, "doc");
                v.remove_attachment(id, "a.txt").unwrap();
            })
        }
    };
    let edit = |v: &mut Vault| at(2001, || set_password(v, "doc", "edited"));
    let both_files = || vec![("a.txt", b"text a".to_vec()), ("b.txt", blob(5, 2000))];
    let only_b = || vec![("b.txt", blob(5, 2000))];
    let owned = attachments_of;
    let expect = |files: Vec<(&str, Vec<u8>)>| -> Files {
        Files(files.into_iter().map(|(n, d)| (n.to_string(), d)).collect())
    };

    // the removal is older than the edit: the edit's version keeps the attachment
    let (a_first, b_first) = both(setup, remove_a(2000), edit);
    for out in [&a_first, &b_first] {
        let id = eid(&out.disk, "doc");
        assert_eq!(owned(&current(&out.disk, id)), expect(both_files()));
        let history = history(&out.disk, id);
        assert_eq!(history.len(), 2, "{:?} first", out.first);
        assert_eq!(owned(&history[0]), expect(both_files()));
        assert_eq!(
            owned(&history[1]),
            expect(only_b()),
            "the removal is in the history"
        );
    }

    // the removal is newer: it is the entry, and the edited version is in the history
    let (a_first, b_first) = both(setup, remove_a(2002), edit);
    for out in [&a_first, &b_first] {
        let id = eid(&out.disk, "doc");
        assert_eq!(owned(&current(&out.disk, id)), expect(only_b()));
        assert_eq!(password(&out.disk, "doc"), "p0");
        let history = history(&out.disk, id);
        assert_eq!(history.len(), 2, "{:?} first", out.first);
        assert_eq!(history[1].password, "edited");
        assert_eq!(owned(&history[1]), expect(both_files()));
        // a.txt is only kept alive by the history now, and is not lost or duplicated
        assert_eq!(pool_size(&fs::read(&out.path).unwrap()), 2);
    }
}

/// Rule: data shared by two entries stays shared where it is unchanged and is not touched by
/// the replacement on one of them: A replaced the attachment of the first entry, B edited the
/// second; both entries have their own bytes and the old data lives once, in the history.
#[test]
fn a_shared_attachment_replaced_on_one_entry_stays_intact_on_the_other() {
    let shared = blob(7, 1500);
    let setup = {
        let shared = shared.clone();
        move |v: &mut Vault| {
            let one = v.add_simple("e1", "user", "p0");
            let two = v.add_simple("e2", "user", "p0");
            v.add_attachment(one, "s.bin", &shared).unwrap();
            v.add_attachment(two, "s-too.bin", &shared).unwrap();
            without_history(v, "e1");
            without_history(v, "e2");
        }
    };
    let (a_first, b_first) = both(
        setup,
        |v| {
            at(2000, || {
                let id = eid(v, "e1");
                v.replace_attachment(id, "s.bin", &blob(8, 1500)).unwrap();
            })
        },
        |v| at(2001, || set_password(v, "e2", "edited")),
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        let e1 = eid(disk, "e1");
        let e2 = eid(disk, "e2");
        assert_eq!(
            attachments_of(&current(disk, e1)),
            files([("s.bin", &blob(8, 1500)[..])])
        );
        assert_eq!(
            attachments_of(&current(disk, e2)),
            files([("s-too.bin", &shared[..])])
        );
        assert_eq!(
            attachments_of(&history(disk, e1)[0]),
            files([("s.bin", &shared[..])])
        );
        assert_eq!(
            attachments_of(&history(disk, e2)[0]),
            files([("s-too.bin", &shared[..])])
        );
        // the shared bytes once, the replacement once
        assert_eq!(
            pool_size(&fs::read(&out.path).unwrap()),
            2,
            "{:?} first",
            out.first
        );
    }
}

/// Rule: an attachment removed from one of two entries that share it, and replaced on the other
/// on the other side: no pool item is lost or left unreferenced.
#[test]
fn a_shared_attachment_removed_on_one_side_and_replaced_on_the_other_leaves_a_healthy_pool() {
    let shared = blob(7, 1500);
    let setup = {
        let shared = shared.clone();
        move |v: &mut Vault| {
            let one = v.add_simple("e1", "user", "p0");
            let two = v.add_simple("e2", "user", "p0");
            v.add_attachment(one, "s.bin", &shared).unwrap();
            v.add_attachment(two, "s.bin", &shared).unwrap();
            without_history(v, "e1");
            without_history(v, "e2");
        }
    };
    let (a_first, b_first) = both(
        setup,
        |v| {
            at(2000, || {
                let id = eid(v, "e1");
                v.remove_attachment(id, "s.bin").unwrap();
            })
        },
        |v| {
            at(2001, || {
                let id = eid(v, "e2");
                v.replace_attachment(id, "s.bin", &blob(9, 10)).unwrap();
            })
        },
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        let (e1, e2) = (eid(disk, "e1"), eid(disk, "e2"));
        assert!(
            current(disk, e1).attachments.is_empty(),
            "{:?} first",
            out.first
        );
        assert_eq!(
            attachments_of(&history(disk, e1)[0]),
            files([("s.bin", &shared[..])])
        );
        assert_eq!(
            attachments_of(&current(disk, e2)),
            files([("s.bin", &blob(9, 10)[..])])
        );
        assert_eq!(
            attachments_of(&history(disk, e2)[0]),
            files([("s.bin", &shared[..])])
        );
        assert_eq!(pool_size(&fs::read(&out.path).unwrap()), 2);
    }
}

/// Rule: the same attachment name with different bytes on the two sides: the newer side's bytes
/// are current, the other side's bytes are in the history, nothing is mixed up.
#[test]
fn the_same_attachment_name_with_different_bytes_on_two_sides_keeps_each_sides_bytes() {
    let (a_first, b_first) = both(
        |v| {
            v.add_simple("doc", "user", "p0");
        },
        |v| {
            at(2000, || {
                let id = eid(v, "doc");
                v.add_attachment(id, "same.txt", b"from A").unwrap();
            })
        },
        |v| {
            at(2001, || {
                let id = eid(v, "doc");
                v.add_attachment(id, "same.txt", b"from B").unwrap();
            })
        },
    );
    for out in [&a_first, &b_first] {
        let id = eid(&out.disk, "doc");
        assert_eq!(
            attachments_of(&current(&out.disk, id)),
            files([("same.txt", &b"from B"[..])]),
            "{:?} first",
            out.first
        );
        let history = history(&out.disk, id);
        assert_eq!(history.len(), 2);
        assert!(history[0].attachments.is_empty());
        assert_eq!(
            attachments_of(&history[1]),
            files([("same.txt", &b"from A"[..])])
        );
    }
}

/// Rule: attachments of an entry that exists on one side only come with it, with the attachments
/// of its history versions.
#[test]
fn a_new_entry_from_the_file_brings_its_attachments_and_those_of_its_history() {
    let (a_first, b_first) = both(
        |_| {},
        |v| {
            at(2000, || {
                let id = v.add_simple("fresh", "user", "p0");
                v.add_attachment(id, "one.bin", &blob(3, 900)).unwrap();
                v.replace_attachment(id, "one.bin", &blob(4, 800)).unwrap();
            })
        },
        |v| {
            at(2001, || {
                v.add_simple("other", "user", "p0");
            })
        },
    );
    for out in [&a_first, &b_first] {
        let id = eid(&out.disk, "fresh");
        assert_eq!(
            attachments_of(&current(&out.disk, id)),
            files([("one.bin", &blob(4, 800)[..])])
        );
        let history = history(&out.disk, id);
        assert_eq!(history.len(), 2, "{:?} first", out.first);
        assert!(history[0].attachments.is_empty());
        assert_eq!(
            attachments_of(&history[1]),
            files([("one.bin", &blob(3, 900)[..])])
        );
        assert_eq!(pool_size(&fs::read(&out.path).unwrap()), 2);
    }
}

/// Rule: protection flags are kept. A file another program wrote holds an unprotected attachment;
/// the other side adds a new one (which the vault stores protected): after the merge the first is
/// still unprotected and the second is protected, whichever version is current.
#[test]
fn protection_flags_of_attachments_survive_the_merge() {
    let legacy = blob(1, 777);
    let fresh = blob(2, 555);
    let base = base_raw({
        let legacy = legacy.clone();
        move |db| {
            db.root_mut().add_entry().edit(|e| {
                e.set_unprotected("Title", "legacy");
                e.set_protected("Password", "p0");
                e.add_attachment("legacy.bin", kdbx::db::Value::unprotected(legacy));
            });
        }
    });
    // the attachment is added later than the edit, so its version is the entry; and earlier
    for added_at in [2002, 2000] {
        let add = |v: &mut Vault| {
            at(added_at, || {
                let id = eid(v, "legacy");
                v.add_attachment(id, "fresh.bin", &blob(2, 555)).unwrap();
            })
        };
        let edit = |v: &mut Vault| at(2001, || set_password(v, "legacy", "edited"));
        for first in [Side::A, Side::B] {
            let out = run_from(&base, add, edit, first);
            let bytes = fs::read(&out.path).unwrap();
            assert_pool_healthy(&bytes);
            // every item of the pool, with its flag: the legacy one unprotected, the new one
            // protected, each once
            assert_eq!(
                raw_pool(&bytes),
                {
                    let mut pool = vec![(legacy.clone(), false), (fresh.clone(), true)];
                    pool.sort();
                    pool
                },
                "added at {added_at}, {first:?} first"
            );
            // the current version's flags
            let wanted: Vec<_> = if added_at == 2002 {
                vec![("legacy", false), ("fresh", true)]
            } else {
                vec![("legacy", false)]
            };
            let flags: Vec<_> = raw_attachments(&bytes)
                .into_iter()
                .map(|(_, name, _, protected)| {
                    (name.trim_end_matches(".bin").to_string(), protected)
                })
                .collect();
            let mut wanted: Vec<_> = wanted
                .into_iter()
                .map(|(n, p)| (n.to_string(), p))
                .collect();
            wanted.sort();
            let mut flags = flags;
            flags.sort();
            assert_eq!(flags, wanted, "added at {added_at}, {first:?} first");
        }
    }
}

// ---- 8. one-time passwords --------------------------------------------------------------------

const SECRET: &str = "JBSWY3DPEHPK3PXP";

fn totp_entry(vault: &mut Vault) {
    let root = root(vault);
    vault
        .add_entry(
            root,
            NewEntry::new("t")
                .with_user_name("user")
                .with_password("p0")
                .with_totp(SECRET),
        )
        .unwrap();
}

fn code_at(vault: &Vault, title: &str) -> String {
    vault
        .totp_at(eid(vault, title), 1_000_000)
        .unwrap()
        .expect("the entry has a one-time password")
        .code()
        .to_string()
}

/// Rule: an entry with a one-time password on both sides, edited on one: the TOTP configuration
/// (the protected `otp` field, hidden from the read model) is unchanged by the merge, in the
/// entry and in the history.
#[test]
fn a_totp_entry_edited_on_both_sides_keeps_its_one_time_password() {
    let before = {
        let v = Vault::from_bytes(&base(totp_entry), &creds()).unwrap();
        code_at(&v, "t")
            + v.reveal(eid(&v, "t"), &vault::FieldRef::Custom("otp".into()))
                .unwrap()
                .expose()
    };
    let (a_first, b_first) = both(
        totp_entry,
        |v| {
            at(2000, || {
                let id = eid(v, "t");
                v.update_entry(id, EntryChanges::new().with_notes("a note"))
                    .unwrap();
            })
        },
        |v| at(2001, || set_password(v, "t", "pb")),
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        let id = eid(disk, "t");
        assert!(
            disk.entries(Filter::All)[0].has_totp,
            "{:?} first",
            out.first
        );
        let after = code_at(disk, "t")
            + disk
                .reveal(id, &vault::FieldRef::Custom("otp".into()))
                .unwrap()
                .expose();
        assert_eq!(after, before);
        for (index, _) in history(disk, id).iter().enumerate() {
            let otp = disk
                .reveal_history(
                    id,
                    u32::try_from(index).unwrap(),
                    &vault::FieldRef::Custom("otp".into()),
                )
                .unwrap();
            assert!(
                otp.expose().contains(SECRET),
                "version {index} lost its secret"
            );
        }
        assert_eq!(out.summary().conflicts, [id]);
    }
}

/// Rule: a new entry with a one-time password from the file arrives with it.
#[test]
fn a_new_totp_entry_from_the_file_arrives_with_its_one_time_password() {
    let expected_code = code_at(
        &Vault::from_bytes(&base(totp_entry), &creds()).unwrap(),
        "t",
    );
    let (a_first, b_first) = both(
        |_| {},
        |v| at(2000, || totp_entry(v)),
        |v| {
            at(2001, || {
                v.add_simple("plain", "u", "p");
            })
        },
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        assert_eq!(code_at(disk, "t"), expected_code);
        let id = eid(disk, "t");
        let otp = disk
            .reveal(id, &vault::FieldRef::Custom("otp".into()))
            .unwrap();
        assert!(otp.expose().contains(SECRET));
        let summaries = disk.entries(Filter::All);
        assert!(summaries.iter().find(|e| e.title == "t").unwrap().has_totp);
        assert!(
            !summaries
                .iter()
                .find(|e| e.title == "plain")
                .unwrap()
                .has_totp
        );
    }
}

/// Rule: the one-time password removed on one side, with a newer edit than the other side's: the
/// removal is the entry (no TOTP) and the other version, with its TOTP, is in the history.
#[test]
fn a_one_time_password_cleared_on_the_newer_side_leaves_the_older_version_in_the_history() {
    let (a_first, b_first) = both(
        totp_entry,
        |v| {
            at(2002, || {
                let id = eid(v, "t");
                v.update_entry(id, EntryChanges::new().with_totp(TotpChange::Clear))
                    .unwrap();
            })
        },
        |v| at(2001, || set_password(v, "t", "pb")),
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        let id = eid(disk, "t");
        assert!(
            !disk.entries(Filter::All)[0].has_totp,
            "{:?} first",
            out.first
        );
        assert_eq!(history_passwords(disk, "t"), ["p0", "pb"]);
        for index in 0..2 {
            let otp = disk
                .reveal_history(id, index, &vault::FieldRef::Custom("otp".into()))
                .unwrap();
            assert!(otp.expose().contains(SECRET));
        }
    }
}

// ---- 9. metadata and groups ----------------------------------------------------------------------

/// Rule: each metadata setting follows its own timestamp: B's later rename of the database wins,
/// A's later change of the default user name wins, and the changes are counted.
#[test]
fn each_database_setting_follows_its_own_timestamp() {
    let (a_first, b_first) = both(
        |_| {},
        |v| {
            at(2000, || assert!(v.rename_database("named by A").unwrap()));
            at(2004, || assert!(v.set_default_user_name("user-a").unwrap()));
        },
        |v| {
            at(2001, || assert!(v.rename_database("named by B").unwrap()));
            at(2003, || assert!(v.set_default_user_name("user-b").unwrap()));
        },
    );
    for out in [&a_first, &b_first] {
        assert_eq!(
            out.disk.database_name(),
            "named by B",
            "{:?} first",
            out.first
        );
        assert_eq!(out.disk.default_user_name(), "user-a");
    }
    // A saved first: B took A's newer default user name; its own name stayed.
    assert_eq!(a_first.summary().settings_changed, 1);
    // B saved first: A took B's newer name; its own default user name stayed.
    assert_eq!(b_first.summary().settings_changed, 1);
}

/// Rule: a setting changed on one side only is taken by the other side.
#[test]
fn a_setting_changed_on_one_side_only_is_taken() {
    let (a_first, b_first) = both(
        one_entry,
        |v| at(2000, || assert!(v.rename_database("new name").unwrap())),
        |v| at(2001, || set_password(v, "one", "pb")),
    );
    for out in [&a_first, &b_first] {
        assert_eq!(
            out.disk.database_name(),
            "new name",
            "{:?} first",
            out.first
        );
        assert_eq!(password(&out.disk, "one"), "pb");
    }
}

/// Rule: a group is one unit like an entry: the newer modification decides name, notes and icon
/// together. A renamed the group, B changed its notes later: B's version is the group.
#[test]
fn a_group_changed_on_both_sides_takes_the_newer_version_whole() {
    let setup = |v: &mut Vault| {
        let root = root(v);
        v.add_group(root, NewGroup::new("Work")).unwrap();
    };
    let rename = |t: i64| {
        move |v: &mut Vault| {
            at(t, || {
                let id = gid(v, "Work");
                v.update_group(id, vault::GroupChanges::new().with_name("Job"))
                    .unwrap();
            })
        }
    };
    let notes = |v: &mut Vault| {
        at(2001, || {
            let id = gid(v, "Work");
            v.update_group(id, vault::GroupChanges::new().with_notes("b's notes"))
                .unwrap();
        })
    };
    // B is newer
    let (a_first, b_first) = both(setup, rename(2000), notes);
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        let view = disk.group(gid(disk, "Work")).unwrap();
        assert_eq!(view.notes, "b's notes", "{:?} first", out.first);
        assert_eq!(view.name, "Work");
    }
    assert_eq!(a_first.summary().groups_updated, 0, "B's group stayed");
    assert_eq!(b_first.summary().groups_updated, 1, "A took B's group");
    // A is newer
    let (a_first, b_first) = both(setup, rename(2002), notes);
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        let view = disk.group(gid(disk, "Job")).unwrap();
        assert_eq!(view.name, "Job", "{:?} first", out.first);
        assert_eq!(view.notes, "");
    }
}

// ---- 10. the master key was changed elsewhere --------------------------------------------------

const NEW_PASSWORD: &str = "the-new-master-password";

fn new_creds() -> Credentials {
    Credentials::password(NEW_PASSWORD)
}

/// A pair where X has changed the master key (and added an entry) and saved, and Y, which still
/// has the old key, has an unsaved new entry.
fn key_changed_by_x() -> (TempDir, std::path::PathBuf, Vault, Vault) {
    let Pair {
        dir,
        path,
        a: mut x,
        b: mut y,
    } = pair(one_entry);
    at(2000, || {
        x.set_credentials(new_creds()).unwrap();
        x.add_simple("added by x", "u", "p");
    });
    at(SAVE_T, || x.save().unwrap());
    at(2001, || {
        y.add_simple("added by y", "u", "p");
    });
    (dir, path, x, y)
}

/// Rule: a file that cannot be opened with the credentials this vault last read the file with
/// (somebody changed the master key) is refused, and nothing changes: not the vault's content,
/// not its dirty flag, not its merge record, not the file, no backup.
#[test]
fn a_file_with_another_master_key_is_refused_and_nothing_changes() {
    let (dir, path, _x, mut y) = key_changed_by_x();
    let file_before = fs::read(&path).unwrap();
    let names_before = dir.names();
    let backup_before = fs::read(dir.join("db.kdbx.bak")).unwrap();
    let state_before = state(&y);
    assert!(y.is_dirty());

    let result = at(SAVE_T + 1, || y.save());
    assert!(matches!(result, Err(Error::DiskKeyChanged)), "{result:?}");
    assert!(y.is_dirty(), "still dirty");
    assert_eq!(
        state(&y),
        state_before,
        "content, order and times as before"
    );
    assert!(y.last_merge().is_none());
    assert_eq!(fs::read(&path).unwrap(), file_before, "file untouched");
    assert_eq!(dir.names(), names_before, "no file created");
    assert_eq!(
        fs::read(dir.join("db.kdbx.bak")).unwrap(),
        backup_before,
        "the backup is untouched"
    );

    // the other ways in say the same
    assert!(matches!(y.merge_from_file(), Err(Error::DiskKeyChanged)));
    assert!(matches!(
        y.merge_bytes(&file_before),
        Err(Error::DiskKeyChanged)
    ));
    assert!(matches!(
        y.prepare_save(Some(&file_before)),
        Err(Error::DiskKeyChanged)
    ));
    assert!(y.is_dirty());
    assert_eq!(state(&y), state_before);
    assert!(y.last_merge().is_none());
    assert_eq!(fs::read(&path).unwrap(), file_before);
}

/// Rule: after the refusal the way out is the explicit overwrite, which writes this vault's
/// version with its (old) key and keeps the other one's file as the backup.
#[test]
fn after_a_key_change_elsewhere_overwriting_is_the_way_out() {
    let (dir, path, _x, mut y) = key_changed_by_x();
    let theirs = fs::read(&path).unwrap();
    assert!(matches!(y.save(), Err(Error::DiskKeyChanged)));
    assert_eq!(
        at(SAVE_T + 1, || y.save_overwriting()).unwrap(),
        SaveOutcome::Saved
    );
    assert!(!y.is_dirty());
    let back = Vault::open(&path, &creds()).unwrap();
    assert_eq!(all_titles(&back), ["added by y", "one"]);
    assert_eq!(fs::read(dir.join("db.kdbx.bak")).unwrap(), theirs);
}

// ---- 11. this vault changed its master key -----------------------------------------------------

/// Rule: this vault changed its key and the file changed on disk meanwhile: the file is opened
/// with the credentials it was read with (the old ones), merged, and the result is saved with the
/// new key. Old credentials no longer open it, and the backup (the other side's file) still does.
#[test]
fn a_vault_that_changed_its_key_merges_the_changed_file_and_saves_with_the_new_key() {
    let mut pair = pair(one_entry);
    at(2000, || {
        pair.a.set_credentials(new_creds()).unwrap();
        pair.a.add_simple("added by a", "u", "p");
    });
    at(2001, || {
        pair.b.add_simple("added by b", "u", "p");
    });
    let theirs = {
        at(SAVE_T, || pair.b.save().unwrap());
        fs::read(&pair.path).unwrap()
    };

    let outcome = at(SAVE_T + 1, || pair.a.save()).unwrap();
    assert_eq!(outcome, SaveOutcome::Saved);
    assert_eq!(pair.a.last_merge().unwrap().entries_added, 1);
    assert!(!pair.a.is_dirty());

    let reopened = Vault::open(&pair.path, &new_creds()).unwrap();
    assert_eq!(all_titles(&reopened), ["added by a", "added by b", "one"]);
    assert!(matches!(
        Vault::open(&pair.path, &creds()),
        Err(Error::WrongCredentials)
    ));
    // the file that was replaced is the backup, under the old key
    assert_eq!(fs::read(pair.dir.join("db.kdbx.bak")).unwrap(), theirs);
    assert!(Vault::open(pair.dir.join("db.kdbx.bak"), &creds()).is_ok());
    // and the vault goes on with the new key
    at(2002, || {
        pair.a.add_simple("later", "u", "p");
    });
    assert_eq!(
        at(SAVE_T + 2, || pair.a.save()).unwrap(),
        SaveOutcome::Saved
    );
    assert!(
        pair.a.last_merge().is_none(),
        "the second save has nothing to merge"
    );
    assert_eq!(
        all_titles(&Vault::open(&pair.path, &new_creds()).unwrap()).len(),
        4
    );
}

/// Rule: the same through `merge_from_file`, which does not write: the file is opened with the
/// old credentials, the vault keeps its new ones, and stays dirty (the key change is unsaved).
#[test]
fn merge_from_file_after_a_key_change_here_opens_the_file_with_the_old_key() {
    let mut pair = pair(one_entry);
    at(2000, || pair.a.set_credentials(new_creds()).unwrap());
    at(2001, || {
        pair.b.add_simple("added by b", "u", "p");
    });
    at(SAVE_T, || pair.b.save().unwrap());
    let summary = pair.a.merge_from_file().unwrap().expect("the file changed");
    assert_eq!(summary.entries_added, 1);
    assert!(pair.a.is_dirty(), "the new key is not saved yet");
    assert_eq!(all_titles(&pair.a), ["added by b", "one"]);
    assert!(pair.a.credentials_summary().has_password);
    at(SAVE_T + 1, || pair.a.save().unwrap());
    assert!(Vault::open(&pair.path, &new_creds()).is_ok());
}

// ---- 14. properties -----------------------------------------------------------------------------

/// Rule: merging the file into itself is nothing: a vault whose file is unchanged answers
/// `Ok(None)`, and leaves everything as it was.
#[test]
fn merging_an_unchanged_file_is_nothing() {
    let mut pair = pair(one_entry);
    let before = state(&pair.a);
    assert!(pair.a.merge_from_file().unwrap().is_none());
    assert!(pair.a.last_merge().is_none());
    assert!(!pair.a.is_dirty());
    assert_eq!(state(&pair.a), before);
    // also after its own save
    at(2000, || {
        pair.a.add_simple("two", "u", "p");
    });
    at(SAVE_T, || pair.a.save().unwrap());
    assert!(pair.a.merge_from_file().unwrap().is_none());
    assert!(!pair.a.is_dirty());
}

/// Rule: `merge_bytes` of the vault's own serialisation (other bytes, same content) merges
/// nothing and changes neither the content nor the dirty flag, clean or dirty.
#[test]
fn merging_ones_own_content_changes_nothing() {
    let mut pair = pair(one_entry);
    let own = pair.a.to_bytes().unwrap();
    let before = state(&pair.a);
    let summary = pair
        .a
        .merge_bytes(&own)
        .unwrap()
        .expect("other bytes than the file's");
    assert!(summary.is_empty(), "{summary:?}");
    assert!(!pair.a.is_dirty());
    assert_eq!(state(&pair.a), before);

    at(2000, || set_password(&mut pair.a, "one", "pa"));
    let own = pair.a.to_bytes().unwrap();
    let before = state(&pair.a);
    let summary = pair
        .a
        .merge_bytes(&own)
        .unwrap()
        .expect("other bytes than the file's");
    assert!(summary.is_empty(), "{summary:?}");
    assert!(pair.a.is_dirty());
    assert_eq!(state(&pair.a), before);
}

/// Rule: a merge is idempotent. The same bytes a second time are the file the vault knows now
/// (`Ok(None)`); different bytes with the same content merge to an empty summary and change
/// nothing.
#[test]
fn merging_the_same_file_twice_changes_nothing_the_second_time() {
    let mut pair = pair(one_entry);
    at(2000, || {
        pair.a.add_simple("from a", "u", "p");
        set_password(&mut pair.a, "one", "pa");
    });
    let bytes = pair.a.to_bytes().unwrap();
    let first = pair.b.merge_bytes(&bytes).unwrap().expect("new content");
    assert_eq!(first.entries_added, 1);
    assert_eq!(first.entries_updated, 1);
    let after_first = state(&pair.b);
    assert!(pair.b.merge_bytes(&bytes).unwrap().is_none());
    assert!(pair.b.last_merge().is_none());
    assert_eq!(state(&pair.b), after_first);

    let same_content_other_bytes = pair.a.to_bytes().unwrap();
    assert_ne!(same_content_other_bytes, bytes);
    let again = pair
        .b
        .merge_bytes(&same_content_other_bytes)
        .unwrap()
        .expect("other bytes");
    assert!(again.is_empty(), "{again:?}");
    assert_eq!(state(&pair.b), after_first);
}

/// Rule: convergence. Two vaults with different edits merge each other's bytes and end with the
/// same entries, histories and attachments.
#[test]
fn two_vaults_that_merge_each_others_bytes_hold_the_same_content() {
    let mut pair = pair(|v| {
        let id = v.add_simple("one", "user", "p0");
        v.add_attachment(id, "f.bin", &blob(1, 500)).unwrap();
        v.add_simple("two", "user", "p0");
    });
    at(2000, || {
        set_password(&mut pair.a, "one", "pa");
        let id = eid(&pair.a, "one");
        pair.a
            .replace_attachment(id, "f.bin", &blob(2, 600))
            .unwrap();
        pair.a.add_simple("a-new", "u", "p");
    });
    at(2001, || {
        set_password(&mut pair.b, "one", "pb");
        set_password(&mut pair.b, "two", "pb2");
        pair.b.add_simple("b-new", "u", "p");
    });
    let from_b = pair.b.to_bytes().unwrap();
    pair.a.merge_bytes(&from_b).unwrap();
    let from_a = pair.a.to_bytes().unwrap();
    pair.b.merge_bytes(&from_a).unwrap();
    assert_eq!(state(&pair.a).content(), state(&pair.b).content());
    assert_eq!(password(&pair.a, "one"), "pb");
    assert_eq!(all_titles(&pair.a), ["a-new", "b-new", "one", "two"]);
}

/// A vault whose file is replaced by `bytes`, with an unsaved change.
fn dirty_pair_with_file(bytes: &[u8]) -> (Pair, State, Vec<u8>) {
    let mut pair = pair(one_entry);
    at(2000, || {
        pair.a.add_simple("unsaved", "u", "p");
    });
    fs::write(&pair.path, bytes).unwrap();
    let state = state(&pair.a);
    (pair, state, bytes.to_vec())
}

fn assert_refused_and_nothing_changed(
    pair: &mut Pair,
    before: &State,
    file: &[u8],
    expected: impl Fn(&Error) -> bool,
) {
    let names = pair.dir.names();
    let results = [
        pair.a.save().map(drop),
        pair.a.merge_from_file().map(drop),
        pair.a.merge_bytes(file).map(drop),
        pair.a.prepare_save(Some(file)).map(drop),
    ];
    for result in results {
        let error = result.expect_err("refused");
        assert!(expected(&error), "{error:?}");
    }
    assert!(pair.a.is_dirty());
    assert_eq!(&state(&pair.a), before);
    assert!(pair.a.last_merge().is_none());
    assert_eq!(fs::read(&pair.path).unwrap(), file, "the file is untouched");
    assert_eq!(pair.dir.names(), names, "nothing is created, no backup");
}

/// Rule: a damaged file on disk (garbage, or a real file cut short) is `DiskFile`, with nothing
/// changed and the file left alone.
#[test]
fn a_damaged_file_on_disk_is_refused_and_nothing_changes() {
    for damaged in [b"this is not a database".to_vec(), Vec::new(), {
        let mut bytes = base(one_entry);
        bytes.truncate(bytes.len() - 40);
        bytes
    }] {
        let (mut pair, before, file) = dirty_pair_with_file(&damaged);
        assert_refused_and_nothing_changed(&mut pair, &before, &file, |e| {
            matches!(e, Error::DiskFile { .. })
        });
        let shown = Error::DiskFile {
            reason: Box::new(Error::NotTheSameDatabase),
        }
        .to_string();
        assert!(shown.contains("cannot be merged"), "{shown}");
    }
}

/// Rule: another database (another root group) is `NotTheSameDatabase`, with nothing changed.
#[test]
fn another_database_on_disk_is_refused_and_nothing_changes() {
    let mut other = Vault::create(&creds(), "Other").unwrap();
    other.add_simple("foreign", "u", "p");
    let bytes = other.to_bytes().unwrap();
    let (mut pair, before, file) = dirty_pair_with_file(&bytes);
    assert_refused_and_nothing_changed(&mut pair, &before, &file, |e| {
        matches!(e, Error::NotTheSameDatabase)
    });
}

/// Rule: a clean vault whose file changed: `merge_from_file` brings it up to date and it stays
/// clean; the following `save()` has nothing to do and nothing to merge.
#[test]
fn a_clean_vault_is_brought_up_to_date_by_merge_from_file_and_stays_clean() {
    let mut pair = pair(one_entry);
    at(2000, || {
        pair.a.add_simple("new in file", "u", "p");
    });
    at(SAVE_T, || pair.a.save().unwrap());
    let file = fs::read(&pair.path).unwrap();

    let summary = pair.b.merge_from_file().unwrap().expect("the file changed");
    assert_eq!(summary.entries_added, 1);
    assert!(!pair.b.is_dirty());
    assert_eq!(pair.b.last_merge(), Some(&summary));
    assert_eq!(all_titles(&pair.b), ["new in file", "one"]);
    assert_eq!(state(&pair.b).content(), state(&pair.a).content());
    assert_eq!(pair.b.save().unwrap(), SaveOutcome::NothingToSave);
    assert!(
        pair.b.last_merge().is_none(),
        "that file was merged already"
    );
    assert_eq!(fs::read(&pair.path).unwrap(), file);
}

/// Rule: a clean vault whose file changed: `save()` merges, finds nothing to write, and says
/// `NothingToSave`, while `last_merge()` tells that something was merged.
#[test]
fn saving_a_clean_vault_whose_file_changed_merges_and_writes_nothing() {
    let mut pair = pair(one_entry);
    at(2000, || {
        pair.a.add_simple("new in file", "u", "p");
    });
    at(SAVE_T, || pair.a.save().unwrap());
    let file = fs::read(&pair.path).unwrap();
    let names = pair.dir.names();

    assert_eq!(pair.b.save().unwrap(), SaveOutcome::NothingToSave);
    let merged = pair.b.last_merge().expect("a merge was made");
    assert_eq!(merged.entries_added, 1);
    assert!(!pair.b.is_dirty());
    assert_eq!(all_titles(&pair.b), ["new in file", "one"]);
    assert_eq!(fs::read(&pair.path).unwrap(), file, "nothing written");
    assert_eq!(pair.dir.names(), names);
}

/// Rule: a dirty vault stays dirty after `merge_from_file` (it has changes the file lacks), and
/// its next save writes the union.
#[test]
fn a_dirty_vault_stays_dirty_after_merge_from_file() {
    let mut pair = pair(one_entry);
    at(2000, || {
        pair.a.add_simple("from a", "u", "p");
    });
    at(SAVE_T, || pair.a.save().unwrap());
    at(2001, || {
        pair.b.add_simple("from b", "u", "p");
    });
    let summary = pair.b.merge_from_file().unwrap().unwrap();
    assert_eq!(summary.entries_added, 1);
    assert!(pair.b.is_dirty());
    assert_eq!(all_titles(&pair.b), ["from a", "from b", "one"]);
    assert_eq!(
        at(SAVE_T + 1, || pair.b.save()).unwrap(),
        SaveOutcome::Saved
    );
    assert!(pair.b.last_merge().is_none(), "merged already, not again");
    assert_eq!(
        all_titles(&Vault::open(&pair.path, &creds()).unwrap()),
        ["from a", "from b", "one"]
    );
}

/// Rule: bytes equal to the known file are not a change (`Ok(None)`).
#[test]
fn merge_bytes_with_the_known_file_is_nothing() {
    let bytes = base(one_entry);
    let mut vault = Vault::from_bytes(&bytes, &creds()).unwrap();
    assert!(vault.merge_bytes(&bytes).unwrap().is_none());
    assert!(vault.last_merge().is_none());
    assert!(!vault.is_dirty());
}

/// Rule: after a merging save the vault knows the merged file, so a second save does not merge
/// again.
#[test]
fn the_second_save_after_a_merge_does_not_merge_again() {
    let mut pair = pair(one_entry);
    at(2000, || {
        pair.a.add_simple("from a", "u", "p");
    });
    at(SAVE_T, || pair.a.save().unwrap());
    at(2001, || {
        pair.b.add_simple("from b", "u", "p");
    });
    at(SAVE_T + 1, || pair.b.save().unwrap());
    assert!(pair.b.last_merge().is_some());
    let backup = fs::read(pair.dir.join("db.kdbx.bak")).unwrap();
    at(2002, || {
        pair.b.add_simple("more from b", "u", "p");
    });
    assert_eq!(
        at(SAVE_T + 2, || pair.b.save()).unwrap(),
        SaveOutcome::Saved
    );
    assert!(pair.b.last_merge().is_none());
    assert_eq!(
        fs::read(pair.dir.join("db.kdbx.bak")).unwrap(),
        backup,
        "its own save is no reason for a new backup"
    );
}

/// Rule: a vault that was created (it descends from no file) and a file that exists is still a
/// changed file: `FileChanged`, never a merge.
#[test]
fn a_created_vault_and_an_existing_file_is_still_file_changed() {
    let bytes = base(one_entry);
    let mut created = Vault::create(&creds(), "Created").unwrap();
    created.add_simple("x", "u", "p");
    assert!(matches!(
        created.prepare_save(Some(&bytes)),
        Err(Error::FileChanged)
    ));
    assert!(created.last_merge().is_none());
    assert!(created.is_dirty());
}

/// Rule: with merging off the old behaviour stays: `FileChanged`, nothing written, vault dirty.
#[test]
fn with_merge_off_a_changed_file_is_file_changed_and_nothing_is_written() {
    let mut pair = pair(one_entry);
    at(2000, || {
        pair.a.add_simple("from a", "u", "p");
    });
    at(SAVE_T, || pair.a.save().unwrap());
    let file = fs::read(&pair.path).unwrap();
    let names = pair.dir.names();

    at(2001, || {
        pair.b.add_simple("from b", "u", "p");
    });
    let options = pair.b.save_options().clone().with_merge(false);
    assert!(!options.merge);
    pair.b.set_save_options(options);
    assert!(matches!(pair.b.save(), Err(Error::FileChanged)));
    assert!(pair.b.is_dirty());
    assert!(pair.b.last_merge().is_none());
    assert_eq!(all_titles(&pair.b), ["from b", "one"]);
    assert_eq!(fs::read(&pair.path).unwrap(), file);
    assert_eq!(pair.dir.names(), names);
    // and the explicit overwrite still works
    assert_eq!(pair.b.save_overwriting().unwrap(), SaveOutcome::Saved);
    // a clean vault with merging off: a changed file is still a changed file
    let mut clean = Vault::open(&pair.path, &creds()).unwrap();
    clean.set_save_options(SaveOptions::default().with_merge(false));
    at(2002, || {
        pair.b.add_simple("again", "u", "p");
    });
    at(SAVE_T + 2, || pair.b.save().unwrap());
    assert!(matches!(clean.save(), Err(Error::FileChanged)));
}

/// Rule: the bytes core (no file system) merges too: `prepare_save(Some(current))` with a changed
/// stored file merges it and reports what it merged in the prepared save.
#[test]
fn the_bytes_core_merges_a_changed_stored_file() {
    let original = base(one_entry);
    let mut a = Vault::from_bytes(&original, &creds()).unwrap();
    let mut b = Vault::from_bytes(&original, &creds()).unwrap();
    at(2000, || {
        a.add_simple("from a", "u", "p");
    });
    at(2001, || {
        b.add_simple("from b", "u", "p");
    });
    let stored_by_a = a.prepare_save(Some(&original)).unwrap().unwrap();
    assert!(
        stored_by_a.merge().is_none(),
        "the stored file was the known one"
    );
    a.commit_saved(&stored_by_a).unwrap();

    let prepared = b
        .prepare_save(Some(stored_by_a.bytes()))
        .unwrap()
        .expect("something to store");
    let merged = prepared.merge().expect("what was merged");
    assert_eq!(merged.entries_added, 1);
    assert_eq!(b.last_merge(), Some(merged));
    assert!(b.is_dirty(), "not committed yet");
    let stored = Vault::from_bytes(prepared.bytes(), &creds()).unwrap();
    assert_eq!(all_titles(&stored), ["from a", "from b", "one"]);
    b.commit_saved(&prepared).unwrap();
    assert!(!b.is_dirty());
    assert!(b.prepare_save(Some(prepared.bytes())).unwrap().is_none());
}

// ---- 15. the summary ----------------------------------------------------------------------------

/// Rule: the counts of `MergeSummary` say what the merge did. A did a bit of everything; B,
/// which did nothing, merged A's file.
#[test]
fn the_summary_counts_what_the_merge_did() {
    let setup = |v: &mut Vault| {
        let root = root(v);
        v.add_group(root, NewGroup::new("Target")).unwrap();
        v.add_simple("e1", "user", "p0");
        v.add_simple("e2", "user", "p0");
        v.add_simple("e3", "user", "p0");
    };
    let mut pair = pair(setup);
    at(2000, || {
        pair.a.add_simple("n1", "u", "p");
        pair.a.add_simple("n2", "u", "p");
        let root = root(&pair.a);
        pair.a.add_group(root, NewGroup::new("NewGroup")).unwrap();
    });
    at(2002, || set_password(&mut pair.a, "e1", "changed"));
    at(2004, || {
        let (id, to) = (eid(&pair.a, "e2"), gid(&pair.a, "Target"));
        pair.a.move_entry(id, to).unwrap();
    });
    at(2006, || {
        let id = eid(&pair.a, "e3");
        pair.a.delete_entry_permanently(id).unwrap();
    });
    at(SAVE_T, || pair.a.save().unwrap());

    let summary = pair.b.merge_from_file().unwrap().unwrap();
    assert_eq!(summary.entries_added, 2, "{summary:?}");
    assert_eq!(summary.entries_deleted, 1, "{summary:?}");
    assert_eq!(summary.entries_moved, 1, "{summary:?}");
    assert_eq!(summary.groups_added, 1, "{summary:?}");
    assert_eq!(summary.groups_deleted, 0);
    assert_eq!(summary.groups_moved, 0);
    assert_eq!(summary.entries_kept, 0);
    assert!(summary.conflicts.is_empty());
    assert_eq!(summary.settings_changed, 0);
    // e1 changed, and e2's move bumped its time: both are updates; nothing else is
    assert_eq!(summary.entries_updated, 2, "{summary:?}");
    assert_eq!(summary.changes(), 2 + 1 + 1 + 1 + 2, "{summary:?}");
    assert!(!summary.is_empty());
    assert_eq!(all_titles(&pair.b), ["e1", "e2", "n1", "n2"]);
}

/// Rule: the summary holds counts and ids, never a title or a password, also in `Debug`.
#[test]
fn the_summary_debug_output_holds_no_titles_and_no_passwords() {
    let mut pair = pair(|v| {
        v.add_simple("PlatypusTitle", "PlatypusUser", "platypus-secret-0");
    });
    at(2000, || {
        set_password(&mut pair.a, "PlatypusTitle", "platypus-secret-a")
    });
    at(2001, || {
        set_password(&mut pair.b, "PlatypusTitle", "platypus-secret-b");
        pair.b
            .add_simple("WombatTitle", "WombatUser", "wombat-secret");
    });
    at(SAVE_T, || pair.a.save().unwrap());
    at(SAVE_T + 1, || pair.b.save().unwrap());
    let summary = pair.b.last_merge().expect("merged");
    assert_eq!(summary.conflicts.len(), 1);
    let shown = format!("{summary:?}");
    for secret in ["Platypus", "Wombat", "platypus", "wombat", "secret"] {
        assert!(!shown.contains(secret), "{shown}");
    }
    assert!(shown.contains("conflicts"), "{shown}");
    assert!(shown.contains("entries_kept"), "{shown}");
}

// ---- 12 and 13. another client: KeePassXC -------------------------------------------------------

const KEEPASSXC_CLI: &str = "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli";

/// Run `keepassxc-cli <command> <database> <rest>` with `password` on standard input.
fn cli(
    command: &str,
    database: &std::path::Path,
    password: &str,
    rest: &[&str],
) -> (bool, String, String) {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(KEEPASSXC_CLI)
        .arg(command)
        .arg(database)
        .args(rest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{password}\n").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn cli_ok(command: &str, database: &std::path::Path, password: &str, rest: &[&str]) -> String {
    let (ok, out, err) = cli(command, database, password, rest);
    assert!(ok, "keepassxc-cli {command} {rest:?} failed: {err}");
    out
}

/// Whether `keepassxc-cli` can be run; see the module documentation for what happens when not.
fn have_keepassxc() -> bool {
    use std::io::Write;
    if std::path::Path::new(KEEPASSXC_CLI).exists() {
        return true;
    }
    assert!(
        std::env::var("KEEDEX_REQUIRE_KEEPASSXC").as_deref() != Ok("1"),
        "KEEDEX_REQUIRE_KEEPASSXC=1, but {KEEPASSXC_CLI} is not installed"
    );
    let _ = writeln!(
        std::io::stderr(),
        "\n!!!!!!!! SKIPPED: {KEEPASSXC_CLI} is not installed, so a cross-tool test checked \
         NOTHING (set KEEDEX_REQUIRE_KEEPASSXC=1 to make this a failure) !!!!!!!!\n"
    );
    false
}

/// What KeePassXC shows of one field of an entry (the password too).
fn xc_field(database: &std::path::Path, entry: &str, attribute: &str) -> String {
    cli_ok("show", database, PASSWORD, &["-s", "-a", attribute, entry])
        .lines()
        .last()
        .unwrap_or_default()
        .to_string()
}

fn xc_titles(database: &std::path::Path) -> Vec<String> {
    let mut titles: Vec<_> = cli_ok("ls", database, PASSWORD, &["-R", "-f"])
        .lines()
        .filter(|l| !l.starts_with("Enter password") && !l.ends_with('/'))
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    titles.sort();
    titles
}

/// Scenario: KeePassXC changes the file while a Keedex vault holds an older read with changes of
/// its own (other entries): the Keedex save merges, both changes are there, and KeePassXC opens
/// the merged file and sees both sides.
#[test]
fn keepassxc_changed_the_file_and_keedex_saves_a_merge_that_keepassxc_reads() {
    if !have_keepassxc() {
        return;
    }
    let mut pair = pair(two_entries);
    at(2000, || set_password(&mut pair.a, "two", "keedex-pw"));
    at(2002, || {
        pair.a.add_simple("keedex-new", "kuser", "kpass");
    });
    cli_ok("edit", &pair.path, PASSWORD, &["-u", "xc-user", "one"]);
    cli_ok("add", &pair.path, PASSWORD, &["-u", "xc", "xc-new"]);
    let xc_version = fs::read(&pair.path).unwrap();

    assert_eq!(pair.a.save().unwrap(), SaveOutcome::Saved);
    let merged = pair.a.last_merge().expect("a merge was made");
    assert_eq!(merged.entries_added, 1, "{merged:?}");
    assert_eq!(
        fs::read(pair.dir.join("db.kdbx.bak")).unwrap(),
        xc_version,
        "KeePassXC's version is the backup"
    );

    // Keedex's own view of the file
    let reopened = Vault::open(&pair.path, &creds()).unwrap();
    assert_eq!(
        all_titles(&reopened),
        ["keedex-new", "one", "two", "xc-new"]
    );
    assert_eq!(current(&reopened, eid(&reopened, "one")).user, "xc-user");
    assert_eq!(password(&reopened, "two"), "keedex-pw");
    // KeePassXC's view of the merged file
    assert_eq!(
        xc_titles(&pair.path),
        ["keedex-new", "one", "two", "xc-new"]
    );
    assert_eq!(xc_field(&pair.path, "one", "UserName"), "xc-user");
    assert_eq!(xc_field(&pair.path, "two", "Password"), "keedex-pw");
    assert_eq!(xc_field(&pair.path, "keedex-new", "Password"), "kpass");
    assert_eq!(xc_field(&pair.path, "xc-new", "UserName"), "xc");
}

/// Scenario: both edited the same entry; KeePassXC's edit is the newer (the real clock against a
/// fixed second in the past): it is the entry, Keedex's version is in its history, and KeePassXC
/// reads the history.
#[test]
fn keepassxc_and_keedex_editing_one_entry_leave_the_newer_current_and_the_other_in_history() {
    if !have_keepassxc() {
        return;
    }
    let mut pair = pair(one_entry);
    at(2000, || set_password(&mut pair.a, "one", "keedex-pw"));
    cli_ok("edit", &pair.path, PASSWORD, &["-u", "xc-user", "one"]);

    assert_eq!(pair.a.save().unwrap(), SaveOutcome::Saved);
    let id = eid(&pair.a, "one");
    assert_eq!(pair.a.last_merge().unwrap().conflicts, [id]);
    let reopened = Vault::open(&pair.path, &creds()).unwrap();
    let now = current(&reopened, id);
    assert_eq!(
        (now.user.as_str(), now.password.as_str()),
        ("xc-user", "p0")
    );
    assert!(history_passwords(&reopened, "one").contains(&"keedex-pw".to_string()));
    assert_eq!(xc_field(&pair.path, "one", "UserName"), "xc-user");
    // KeePassXC lists the versions of the entry too
    let shown = cli_ok("show", &pair.path, PASSWORD, &["-s", "one"]);
    assert!(shown.contains("xc-user"), "{shown}");
}

/// Scenario: a file last saved by KeePassXC is merged into a vault with unsaved changes by
/// `merge_from_file`, which does not write; the vault then saves the union, and KeePassXC reads it.
#[test]
fn a_file_saved_by_keepassxc_merges_into_a_vault_by_merge_from_file() {
    if !have_keepassxc() {
        return;
    }
    let mut pair = pair(one_entry);
    at(2000, || {
        pair.a.add_simple("keedex-new", "kuser", "kpass");
    });
    cli_ok("add", &pair.path, PASSWORD, &["-u", "xc", "xc-new"]);
    let xc_version = fs::read(&pair.path).unwrap();

    let summary = pair.a.merge_from_file().unwrap().expect("the file changed");
    assert_eq!(summary.entries_added, 1, "{summary:?}");
    assert!(pair.a.is_dirty());
    assert_eq!(fs::read(&pair.path).unwrap(), xc_version, "nothing written");
    assert_eq!(all_titles(&pair.a), ["keedex-new", "one", "xc-new"]);

    assert_eq!(pair.a.save().unwrap(), SaveOutcome::Saved);
    assert!(pair.a.last_merge().is_none());
    assert_eq!(xc_titles(&pair.path), ["keedex-new", "one", "xc-new"]);
}

/// Scenario: a clean vault whose file KeePassXC changed is brought up to date and stays clean.
#[test]
fn a_clean_vault_follows_what_keepassxc_saved() {
    if !have_keepassxc() {
        return;
    }
    let mut pair = pair(one_entry);
    cli_ok("add", &pair.path, PASSWORD, &["-u", "xc", "xc-new"]);
    cli_ok("edit", &pair.path, PASSWORD, &["-u", "xc-user", "one"]);
    let summary = pair.a.merge_from_file().unwrap().unwrap();
    assert_eq!(summary.entries_added, 1, "{summary:?}");
    assert_eq!(all_titles(&pair.a), ["one", "xc-new"]);
    assert_eq!(current(&pair.a, eid(&pair.a, "one")).user, "xc-user");
}

/// What KeePassXC writes for an entry that Keedex created differs in representation only: it
/// adds an Auto-Type block with the defaults and a key icon (index 0) where Keedex wrote none.
/// That is no change by anybody, so an entry that only one side edited must be a plain update:
/// no conflict, no copy of the old version in its history next to the one KeePassXC filed, and
/// a clean vault must stay clean.
#[test]
fn keepassxc_re_saving_an_entry_is_not_a_change_to_merge() {
    if !have_keepassxc() {
        return;
    }
    // a clean vault whose file KeePassXC edited: it follows, and stays clean
    let mut pair = pair(two_entries);
    cli_ok("edit", &pair.path, PASSWORD, &["-u", "xc-user", "one"]);
    let summary = pair.a.merge_from_file().unwrap().unwrap();
    assert!(summary.conflicts.is_empty(), "{summary:?}");
    assert!(!pair.a.is_dirty(), "nothing in memory that the file lacks");
    assert_eq!(
        history_passwords(&pair.a, "one"),
        ["p0"],
        "one version, not two"
    );
    assert_eq!(pair.a.save().unwrap(), SaveOutcome::NothingToSave);

    // a vault with an edit of another entry: its untouched entries are not conflicts either
    let mut second = self::pair(two_entries);
    at(2000, || set_password(&mut second.a, "two", "keedex-pw"));
    cli_ok("edit", &second.path, PASSWORD, &["-u", "xc-user", "one"]);
    second.a.save().unwrap();
    let merged = second.a.last_merge().unwrap();
    assert!(merged.conflicts.is_empty(), "{merged:?}");
    assert_eq!(history_passwords(&second.a, "one"), ["p0"]);
    assert_eq!(history_passwords(&second.a, "two"), ["p0"]);
}

/// Scenario: the file on disk is KDBX 3.1 written by another program (a KeePassXC sample, edited
/// by `keepassxc-cli`, which keeps the version): the merge reads it, and the vault, which writes
/// KDBX 4.1 only, saves the union as 4.1.
#[test]
fn a_kdbx_3_1_file_changed_by_keepassxc_is_merged_and_saved_as_4_1() {
    if !have_keepassxc() {
        return;
    }
    let sample = common::samples().join("keepass2/keepassxc-newdatabase-kdbx31.kdbx");
    let sample_credentials = common::credentials(&sample);
    let sample_password = fs::read_to_string(sample.with_extension("password")).unwrap();
    let dir = TempDir::new("kdbx31");
    let path = dir.join("old.kdbx");
    fs::copy(&sample, &path).unwrap();
    assert!(common::is_kdbx3(&fs::read(&path).unwrap()));

    let mut vault = Vault::open(&path, &sample_credentials).unwrap();
    let original_titles = all_titles(&vault);
    vault.add_simple("keedex-new", "kuser", "kpass");
    cli_ok("add", &path, &sample_password, &["-u", "xc", "xc-new"]);
    assert!(
        common::is_kdbx3(&fs::read(&path).unwrap()),
        "KeePassXC kept the version, so the file on disk is 3.1"
    );

    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
    assert_eq!(vault.last_merge().unwrap().entries_added, 1);
    let written = fs::read(&path).unwrap();
    assert!(!common::is_kdbx3(&written), "the vault writes 4.1");
    let reopened = Vault::open(&path, &sample_credentials).unwrap();
    let mut expected = original_titles;
    expected.extend(["keedex-new".to_string(), "xc-new".to_string()]);
    expected.sort();
    assert_eq!(all_titles(&reopened), expected);
}
