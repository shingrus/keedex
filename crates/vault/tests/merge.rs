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

/// Rule: an entry that only one side changed is not a conflict: the changed version is newer, so
/// it is the entry (a fast-forward), the history has what the changing side had.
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
/// than an edit on the other side wins the whole entry and the edit goes to the history, as a
/// conflict. The times decide who wins; what the vault knows of the version both started from
/// changes nothing here, because the loser's side did change the entry.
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

/// Rule: a move that is OLDER than an edit on the other side does not hide the edit: the edit is
/// the entry, in the place the move put it, and the vault that only moved it did not change
/// the entry, so when it is the one that merges there is no conflict.
#[test]
fn an_edit_later_than_a_move_is_the_entry_in_the_place_of_the_move() {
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
        assert_eq!(group_of(disk, "one"), gid(disk, "G1"), "{:?}", out.first);
        assert_eq!(password(disk, "one"), "edited", "the edit is the entry");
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
/// entry (the times decide: the move bumps the modification time), it is in the bin, the edit is
/// in its history, and a conflict is reported (both sides changed the entry).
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
        // the current version is the recycled one, not the edit
        assert_eq!(password(disk, "one"), "p0", "{:?} first", out.first);
        assert!(history_passwords(disk, "one").contains(&"edited".to_string()));
        // the same in the vault that merged
        assert_eq!(password(&out.merger, "one"), "p0", "{:?} first", out.first);
        assert!(
            history_passwords(&out.merger, "one").contains(&"edited".to_string()),
            "{:?} first",
            out.first
        );
        assert_eq!(
            out.summary().conflicts,
            [eid(&out.merger, "one")],
            "{:?} first: both sides changed it",
            out.first
        );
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

/// Rule: the version that lost a conflict is never removed by the history limits of the merge. With
/// a limit of 0 versions the history is one version over the limit, holds exactly the loser, and
/// the conflict is listed too; both directions give the same history. (The next ordinary edit of
/// the entry applies the limit again: see
/// `an_ordinary_edit_after_a_merge_applies_a_limit_that_the_merge_exceeded`.)
#[test]
fn with_a_history_limit_of_zero_the_loser_is_kept_one_version_over_the_limit() {
    let (a_first, b_first) = both(
        limited_entry(0),
        |v| at(2000, || set_password(v, "one", "pa")),
        |v| at(2001, || set_password(v, "one", "pb")),
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        let id = eid(disk, "one");
        assert_eq!(password(disk, "one"), "pb", "{:?} first", out.first);
        assert_eq!(
            history_passwords(disk, "one"),
            ["pa"],
            "{:?} first: the loser is the whole history, over a limit of 0",
            out.first
        );
        assert_eq!(disk.history_limits().max_items, Some(0));
        // the conflict is listed as well
        let last = out.merger.last_merge().expect("the merge is remembered");
        assert_eq!(last.conflicts, [id]);
    }
}

/// Rule: with a limit of 1 the history is the filed loser alone.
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

// ---- 16. the version that lost is kept, whatever the history limits say ------------------------

fn edit_five_times_from_2002(vault: &mut Vault) {
    for (t, p) in [
        (2002, "pa1"),
        (2004, "pa2"),
        (2006, "pa3"),
        (2008, "pa4"),
        (2010, "pa5"),
    ] {
        at(t, || set_password(vault, "one", p));
    }
}

fn edit_once_at_2001(vault: &mut Vault) {
    at(2001, || set_password(vault, "one", "pb"));
}

/// Rule: the version that lost a conflict is never removed by the history limits of that merge;
/// the older versions are trimmed to make room instead. B edited once (second 2001), A five times
/// (2002 to 2010) under a limit of 3: B's only version is the oldest of all, which the limit alone
/// would have cut at once. It is kept, with the two newest of the others, and both directions end
/// with the same history.
#[test]
fn the_loser_that_is_the_oldest_version_survives_a_count_limit_of_three() {
    let (a_first, b_first) = both(
        limited_entry(3),
        edit_five_times_from_2002,
        edit_once_at_2001,
    );
    for out in [&a_first, &b_first] {
        assert_eq!(password(&out.disk, "one"), "pa5", "{:?} first", out.first);
        assert_eq!(
            history_passwords(&out.disk, "one"),
            ["pb", "pa3", "pa4"],
            "{:?} first: the loser and the two newest others",
            out.first
        );
        assert_eq!(out.summary().conflicts, [eid(&out.disk, "one")]);
    }
}

/// Rule: with a count limit of 1 the history is the loser alone, though every version of the
/// winner's side is newer than it: A edited three times after B's one edit.
#[test]
fn the_loser_alone_fills_a_count_limit_of_one_though_newer_versions_exist() {
    let (a_first, b_first) = both(
        limited_entry(1),
        |v| {
            for (t, p) in [(2002, "pa1"), (2004, "pa2"), (2006, "pa3")] {
                at(t, || set_password(v, "one", p));
            }
        },
        edit_once_at_2001,
    );
    for out in [&a_first, &b_first] {
        assert_eq!(password(&out.disk, "one"), "pa3", "{:?} first", out.first);
        assert_eq!(
            history_passwords(&out.disk, "one"),
            ["pb"],
            "{:?} first",
            out.first
        );
    }
}

/// The base of the size-limit scenarios: an entry with a 4 KiB attachment, under a limit on the
/// total size of the history versions of an entry.
fn with_big_attachment(max_size_bytes: u64) -> impl Fn(&mut Vault) {
    move |vault: &mut Vault| {
        vault.set_history_limits(HistoryLimits::new(None, Some(max_size_bytes)));
        let id = vault.add_simple("one", "user", "p0");
        vault.add_attachment(id, "big.bin", &blob(7, 4096)).unwrap();
        without_history(vault, "one");
    }
}

/// Rule: a size limit that cannot be met without the loser leaves the loser in the history anyway.
/// Every version of the entry carries the 4 KiB attachment, so a limit of 1000 bytes holds no
/// version at all; the loser is the whole history, in both directions.
#[test]
fn a_size_limit_that_no_version_fits_does_not_remove_the_loser() {
    let (a_first, b_first) = both(
        with_big_attachment(1000),
        |v| at(2000, || set_password(v, "one", "pa")),
        |v| at(2001, || set_password(v, "one", "pb")),
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        assert_eq!(password(disk, "one"), "pb", "{:?} first", out.first);
        let history = history(disk, eid(disk, "one"));
        assert_eq!(
            history
                .iter()
                .map(|v| v.password.as_str())
                .collect::<Vec<_>>(),
            ["pa"],
            "{:?} first: the loser stays over the size limit",
            out.first
        );
        assert_eq!(
            attachments_of(&history[0]),
            files([("big.bin", &blob(7, 4096)[..])]),
            "with its attachment, byte for byte"
        );
        assert_eq!(out.summary().conflicts, [eid(disk, "one")]);
    }
}

/// Rule: a size limit that holds one version makes room for the loser by trimming the older
/// versions: B edited once (2001), A three times; the limit of 6000 bytes holds one version of
/// 4 KiB, and it is B's, though A's versions are newer.
#[test]
fn a_size_limit_trims_the_other_versions_to_make_room_for_the_loser() {
    let (a_first, b_first) = both(
        with_big_attachment(6000),
        |v| {
            for (t, p) in [(2000, "pa1"), (2002, "pa2"), (2004, "pa3")] {
                at(t, || set_password(v, "one", p));
            }
        },
        edit_once_at_2001,
    );
    for out in [&a_first, &b_first] {
        assert_eq!(password(&out.disk, "one"), "pa3", "{:?} first", out.first);
        assert_eq!(
            history_passwords(&out.disk, "one"),
            ["pb"],
            "{:?} first",
            out.first
        );
    }
}

/// Rule: what the merge left over the limit is temporary: the next ordinary edit of the entry
/// applies the limits again, as for any version, and the history shrinks back to them. For a
/// count limit of 0 and for a size limit that no version fits, the history is empty again.
#[test]
fn an_ordinary_edit_after_a_merge_applies_a_limit_that_the_merge_exceeded() {
    type Setup = Box<dyn Fn(&mut Vault)>;
    let scenarios: [(&str, Setup); 2] = [
        ("a count limit of 0", Box::new(limited_entry(0))),
        (
            "a size limit of 1000 bytes",
            Box::new(with_big_attachment(1000)),
        ),
    ];
    for (what, setup) in scenarios {
        let (mut a_first, mut b_first) = both(
            &setup,
            |v| at(2000, || set_password(v, "one", "pa")),
            |v| at(2001, || set_password(v, "one", "pb")),
        );
        for out in [&mut a_first, &mut b_first] {
            assert_eq!(
                history_passwords(&out.merger, "one"),
                ["pa"],
                "{what}, {:?} first: over the limit after the merge",
                out.first
            );
            at(9500, || set_password(&mut out.merger, "one", "pc"));
            assert_eq!(
                history_passwords(&out.merger, "one"),
                Vec::<String>::new(),
                "{what}, {:?} first: the edit applied the limit",
                out.first
            );
            // and the edit is saved like any other
            at(9501, || out.merger.save().unwrap());
            let disk = Vault::open(&out.path, &creds()).unwrap();
            assert_eq!(password(&disk, "one"), "pc");
            assert!(history_passwords(&disk, "one").is_empty(), "{what}");
        }
    }
}

/// Rule: the equal-second tie keeps the version in memory, files the one from the disk, and the
/// merge says so in `warnings` (two versions of one entry changed in the same second).
#[test]
fn an_edit_in_the_same_second_on_both_sides_is_a_warning_and_the_memory_version_stays() {
    let (a_first, b_first) = both_unconverged(
        one_entry,
        |v| at(2000, || set_password(v, "one", "pa")),
        |v| at(2000, || set_password(v, "one", "pb")),
    );
    // A saved first: B, which merged, kept its own version; B saved first: A kept its own.
    assert_eq!(password(&a_first.disk, "one"), "pb");
    assert_eq!(password(&b_first.disk, "one"), "pa");
    for (out, kept, filed) in [(&a_first, "pb", "pa"), (&b_first, "pa", "pb")] {
        let summary = out.summary();
        assert!(summary.warnings >= 1, "{:?} first: {summary:?}", out.first);
        assert_eq!(summary.entries_kept, 1, "{:?} first", out.first);
        assert_eq!(summary.conflicts, [eid(&out.disk, "one")]);
        assert_eq!(password(&out.merger, "one"), kept);
        assert!(
            history_passwords(&out.disk, "one").contains(&filed.to_string()),
            "{:?} first: the other version is filed",
            out.first
        );
    }
    // an edit of one side only warns of nothing
    let (a_first, _) = both(
        one_entry,
        |v| at(2000, || set_password(v, "one", "pa")),
        |_| {},
    );
    assert_eq!(a_first.summary().warnings, 0);
}

// ---- 17. settings that another program changed ---------------------------------------------------

/// A moment, as the file stores it.
fn time(seconds: i64) -> chrono::NaiveDateTime {
    chrono::DateTime::from_timestamp(seconds, 0)
        .unwrap()
        .naive_utc()
}

/// Another program rewrites the file at `path` (with the credentials of the tests): `change` edits
/// the raw database with the clock at `t`. The bytes it wrote are returned.
fn rewrite_file(
    path: &std::path::Path,
    t: i64,
    change: impl FnOnce(&mut kdbx::Database),
) -> Vec<u8> {
    let mut db = kdbx::open(&fs::read(path).unwrap(), &creds()).unwrap();
    at(t, || change(&mut db));
    let bytes = kdbx::save(&db, &creds()).unwrap();
    fs::write(path, &bytes).unwrap();
    bytes
}

fn sample_config(name: &str) -> kdbx::DatabaseConfig {
    let path = common::samples().join(format!("keepass2/{name}.kdbx"));
    kdbx::open(&fs::read(&path).unwrap(), &common::credentials(&path))
        .unwrap()
        .config
}

/// What a program with other tastes than Keedex's template does to a database: Argon2d (cheap:
/// 1 MiB, two passes) in place of the AES key derivation, ChaCha20 in place of AES-256 as the
/// outer cipher, and no compression.
fn another_programs_taste(db: &mut kdbx::Database) {
    let chacha = sample_config("gokeepasslib-chacha-argon2");
    let plain = sample_config("gokeepasslib-nocompression");
    db.config.kdf_config = chacha.kdf_config;
    db.config.outer_cipher_config = chacha.outer_cipher_config;
    db.config.compression_config = plain.compression_config;
}

/// The key derivation, the outer cipher, the compression and the inner cipher of a database, as
/// `Debug` shows them.
fn config_of(config: &kdbx::DatabaseConfig) -> [String; 4] {
    [
        format!("{:?}", config.kdf_config),
        format!("{:?}", config.outer_cipher_config),
        format!("{:?}", config.compression_config),
        format!("{:?}", config.inner_cipher_config),
    ]
}

fn config_of_file(path: &std::path::Path) -> [String; 4] {
    config_of(
        &kdbx::open(&fs::read(path).unwrap(), &creds())
            .unwrap()
            .config,
    )
}

/// Edit the first entry of a raw database, as another program would.
fn edit_first_entry(db: &mut kdbx::Database, notes: &str) {
    let id = db.iter_all_entries().next().unwrap().id();
    db.entry_mut(id)
        .unwrap()
        .edit_tracking(|e| e.set_unprotected("Notes", notes));
}

/// Rule: the key derivation, the outer cipher and the compression of the file are adopted by a
/// merge, always (the vault cannot change them itself), and so is the history limit of the file
/// when the file's settings are newer. A clean vault merges such a file and stays clean; its next
/// save writes what the other program chose, not the vault's old settings, and the vault's own
/// credentials open it.
#[test]
fn a_clean_vault_adopts_what_another_program_chose_and_saves_it_back_unchanged() {
    let Pair {
        dir: _dir,
        path,
        mut a,
        ..
    } = pair(one_entry);
    let ours = config_of_file(&path);
    let theirs_bytes = rewrite_file(&path, 3000, |db| {
        another_programs_taste(db);
        db.meta.history_max_items = Some(77);
        db.meta.settings_changed = Some(kdbx::db::Times::now());
        edit_first_entry(db, "theirs");
    });
    let theirs = config_of(&kdbx::open(&theirs_bytes, &creds()).unwrap().config);
    for i in 0..3 {
        assert_ne!(ours[i], theirs[i], "the other program changed piece {i}");
    }
    assert_eq!(ours[3], theirs[3]);

    let summary = at(4000, || a.merge_from_file()).unwrap().expect("changed");
    assert!(summary.settings_changed >= 1, "{summary:?}");
    assert!(!a.is_dirty(), "a clean vault stays clean");
    assert_eq!(a.history_limits().max_items, Some(77));

    // an edit and a save: what is written is what the other program chose
    at(5000, || set_password(&mut a, "one", "new"));
    at(5001, || a.save()).unwrap();
    assert_eq!(
        config_of_file(&path),
        theirs,
        "key derivation, ciphers, compression"
    );
    let saved = kdbx::open(&fs::read(&path).unwrap(), &creds()).unwrap();
    assert_eq!(saved.meta.history_max_items, Some(77));
    // the saved file opens with the vault's credentials, in a new vault, with both changes
    let reopened = Vault::open(&path, &creds()).unwrap();
    assert_eq!(reopened.history_limits().max_items, Some(77));
    assert_eq!(password(&reopened, "one"), "new");
    assert_eq!(current(&reopened, eid(&reopened, "one")).notes, "theirs");
}

/// Rule: a vault with changes of its own keeps its own settings that have no time of their own
/// when the file's settings are older than the vault's (here the other program's clock was
/// behind: the vault itself never moves the time of the settings), but the key derivation, the
/// ciphers and the compression are the file's all the same.
#[test]
fn a_dirty_vault_keeps_its_own_history_limit_when_its_settings_are_newer_but_adopts_the_key_derivation()
 {
    let Pair {
        dir: _dir,
        path,
        mut a,
        ..
    } = pair(one_entry);
    let theirs_bytes = rewrite_file(&path, 3000, |db| {
        another_programs_taste(db);
        db.meta.history_max_items = Some(77);
        db.meta.settings_changed = Some(time(50)); // older than the template's (second 100)
        edit_first_entry(db, "theirs");
    });
    let theirs = config_of(&kdbx::open(&theirs_bytes, &creds()).unwrap().config);

    at(2000, || {
        assert!(a.set_history_limits(HistoryLimits::new(Some(5), None)))
    });
    assert!(a.is_dirty());
    at(4000, || a.merge_from_file()).unwrap().expect("changed");
    assert!(a.is_dirty());
    assert_eq!(a.history_limits().max_items, Some(5), "its own limit stays");
    assert_eq!(current(&a, eid(&a, "one")).notes, "theirs");

    at(SAVE_T, || a.save()).unwrap();
    assert_eq!(config_of_file(&path), theirs, "the file's key derivation");
    let saved = kdbx::open(&fs::read(&path).unwrap(), &creds()).unwrap();
    assert_eq!(saved.meta.history_max_items, Some(5));
    assert!(Vault::open(&path, &creds()).is_ok());
}

/// A file whose settings have the same time as the vault's (or none, as the vault's): the history
/// limit the vault has after merging it, clean or with a change of its own.
fn history_limit_after_a_file_with_the_same_settings_time(base: &[u8], dirty: bool) -> Option<u32> {
    let Pair {
        dir: _dir,
        path,
        mut a,
        ..
    } = pair_from(base);
    rewrite_file(&path, 3000, |db| {
        db.meta.history_max_items = Some(77);
        edit_first_entry(db, "theirs");
    });
    if dirty {
        at(2000, || {
            assert!(a.set_history_limits(HistoryLimits::new(Some(5), None)))
        });
    }
    at(4000, || a.merge_from_file()).unwrap().expect("changed");
    assert_eq!(a.is_dirty(), dirty);
    a.history_limits().max_items
}

/// Rule: where the time of the settings is equal or unknown on both sides, a vault that was clean
/// takes the file's settings (it ends up as the file is), and a vault with changes of its own
/// keeps its own.
#[test]
fn on_equal_or_unknown_settings_times_a_clean_vault_follows_the_file_and_a_dirty_one_keeps_its_own()
{
    // equal: the template's time, in the vault's base and in the file
    let equal = base(one_entry);
    assert_eq!(
        history_limit_after_a_file_with_the_same_settings_time(&equal, false),
        Some(77)
    );
    assert_eq!(
        history_limit_after_a_file_with_the_same_settings_time(&equal, true),
        Some(5)
    );
    // unknown: no time of the settings anywhere
    let unknown = base_raw(|db| {
        db.meta.settings_changed = None;
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected("Title", "one");
        entry.set_unprotected("UserName", "user");
        entry.set_protected("Password", "p0");
    });
    assert_eq!(
        history_limit_after_a_file_with_the_same_settings_time(&unknown, false),
        Some(77)
    );
    assert_eq!(
        history_limit_after_a_file_with_the_same_settings_time(&unknown, true),
        Some(5)
    );
}

/// Rule: a clean vault whose file changed ends up with what a fresh open of the file gives, and
/// is clean. B edits, adds, moves, deletes, renames and changes a limit; A, which did nothing,
/// merges the file. Compared: everything the public API shows (every entry, its history and its
/// attachments, the groups and the order of everything), the name, the limits, and the key
/// derivation and metadata of the serialised database. Nothing is ignored here: the tidying
/// that the module documentation names (order of what memory has, history versions memory still
/// had, references) has nothing to do in a scenario where memory has nothing the file lacks.
#[test]
fn a_clean_vault_that_merges_the_changed_file_holds_what_a_fresh_open_of_it_holds() {
    let Pair {
        dir: _dir,
        path,
        mut a,
        mut b,
    } = pair(|v| {
        let root = root(v);
        v.add_group(root, NewGroup::new("G1")).unwrap();
        v.add_group(root, NewGroup::new("G2")).unwrap();
        let id = v.add_simple("one", "user", "p0");
        v.add_attachment(id, "f.bin", &blob(1, 500)).unwrap();
        v.add_simple("two", "user", "p0");
        v.add_simple("three", "user", "p0");
    });
    at(2000, || {
        set_password(&mut b, "one", "pb");
        let id = eid(&b, "one");
        b.replace_attachment(id, "f.bin", &blob(2, 600)).unwrap();
    });
    at(2001, || {
        b.add_simple("new", "u", "p");
        let root = root(&b);
        b.add_group(root, NewGroup::new("G3")).unwrap();
    });
    at(2002, || {
        let (id, to) = (eid(&b, "two"), gid(&b, "G1"));
        b.move_entry(id, to).unwrap();
    });
    at(2003, || {
        let id = eid(&b, "three");
        b.delete_entry_permanently(id).unwrap();
    });
    at(2004, || assert!(b.rename_database("renamed").unwrap()));
    at(2005, || {
        assert!(b.set_history_limits(HistoryLimits::new(Some(4), None)))
    });
    at(SAVE_T, || b.save().unwrap());
    let file = fs::read(&path).unwrap();

    let summary = at(SAVE_T + 1, || a.merge_from_file())
        .unwrap()
        .expect("changed");
    assert!(!summary.is_empty());
    assert!(!a.is_dirty(), "nothing in memory that the file lacks");
    assert_eq!(fs::read(&path).unwrap(), file, "nothing is written");

    let fresh = Vault::open(&path, &creds()).unwrap();
    assert_eq!(state(&a), state(&fresh));
    assert_eq!(a.database_name(), "renamed");
    assert_eq!(a.database_name(), fresh.database_name());
    assert_eq!(a.history_limits(), fresh.history_limits());
    assert_eq!(a.history_limits().max_items, Some(4));
    // the serialised databases: same key derivation, ciphers, compression and metadata
    let merged_raw = kdbx::open(&a.to_bytes().unwrap(), &creds()).unwrap();
    let fresh_raw = kdbx::open(&fresh.to_bytes().unwrap(), &creds()).unwrap();
    assert_eq!(config_of(&merged_raw.config), config_of(&fresh_raw.config));
    assert_eq!(merged_raw.meta, fresh_raw.meta);
}

/// Scenario: everything a merge can leave in a file at once, read by KeePassXC. Another program
/// (the fork, then KeePassXC itself) turns the file into Argon2d with ChaCha20 and a history limit
/// of one version, and edits an entry twice; the vault, which read the file before and has edited
/// the same entry and added an entry with an attachment, saves: it adopts the key derivation, the
/// cipher and the limit of the file, and the version of the entry that lost (older than the
/// other program's) stays in the history, though the limit of one would have kept a newer
/// version of the other program instead. KeePassXC opens the result and lists the entries and
/// the attachments.
#[test]
fn keepassxc_reads_a_merge_with_a_conflict_a_kept_loser_an_attachment_and_adopted_settings() {
    if !have_keepassxc() {
        return;
    }
    let Pair {
        dir, path, mut a, ..
    } = pair(|v| {
        v.set_history_limits(HistoryLimits::new(Some(3), None));
        let id = v.add_simple("doc", "user", "p0");
        v.add_attachment(id, "base.txt", b"base text").unwrap();
        without_history(v, "doc");
        v.add_simple("one", "user", "p0");
    });
    // the other program: the fork changes the settings, KeePassXC edits "doc" twice (it files
    // the version it replaces each time, and holds the history to one version)
    rewrite_file(&path, 1500, |db| {
        another_programs_taste(db);
        db.meta.history_max_items = Some(1);
        db.meta.settings_changed = Some(kdbx::db::Times::now());
    });
    cli_ok("edit", &path, PASSWORD, &["-u", "xc-user-1", "doc"]);
    cli_ok("edit", &path, PASSWORD, &["-u", "xc-user-2", "doc"]);
    let xc_version = fs::read(&path).unwrap();
    let [kdf, cipher, ..] = config_of_file(&path);
    assert!(kdf.contains("Argon2"), "{kdf}");
    assert!(cipher.contains("ChaCha20"), "{cipher}");

    // the vault: two edits of "doc" long before KeePassXC's, and a new entry with an attachment
    at(2000, || set_password(&mut a, "doc", "pa1"));
    at(2002, || set_password(&mut a, "doc", "pa2"));
    at(2004, || {
        let id = a.add_simple("keedex-new", "kuser", "kpass");
        a.add_attachment(id, "new.bin", &blob(3, 300)).unwrap();
    });
    assert_eq!(a.save().unwrap(), SaveOutcome::Saved);
    let merged = a.last_merge().expect("a merge was made");
    assert_eq!(merged.conflicts, [eid(&a, "doc")], "{merged:?}");
    assert_eq!(
        fs::read(dir.join("db.kdbx.bak")).unwrap(),
        xc_version,
        "KeePassXC's version is the backup"
    );

    // Keedex's view of the file: KeePassXC's edit is current, the loser is the whole history
    let reopened = Vault::open(&path, &creds()).unwrap();
    let id = eid(&reopened, "doc");
    assert_eq!(current(&reopened, id).user, "xc-user-2");
    assert_eq!(history_passwords(&reopened, "doc"), ["pa2"]);
    assert_eq!(reopened.history_limits().max_items, Some(1));
    let saved = config_of_file(&path);
    assert!(saved[0].contains("Argon2"), "{saved:?}");
    assert!(saved[1].contains("ChaCha20"), "{saved:?}");
    assert_eq!(
        reopened
            .attachment(eid(&reopened, "keedex-new"), "new.bin")
            .unwrap()
            .expose(),
        &blob(3, 300)[..]
    );

    // KeePassXC's view
    assert_eq!(xc_titles(&path), ["doc", "keedex-new", "one"]);
    assert_eq!(xc_field(&path, "doc", "UserName"), "xc-user-2");
    assert_eq!(xc_field(&path, "keedex-new", "Password"), "kpass");
    let info = cli_ok("db-info", &path, PASSWORD, &[]);
    assert!(info.contains("Argon2d"), "{info}");
    assert!(info.contains("ChaCha20"), "{info}");
    assert!(info.contains("Number of entries: 3"), "{info}");
    let shown = cli_ok("show", &path, PASSWORD, &["--show-attachments", "doc"]);
    assert!(shown.contains("base.txt"), "{shown}");
    let shown = cli_ok(
        "show",
        &path,
        PASSWORD,
        &["--show-attachments", "keedex-new"],
    );
    assert!(shown.contains("new.bin"), "{shown}");
    let exported = dir.join("exported.bin");
    cli_ok(
        "attachment-export",
        &path,
        PASSWORD,
        &["keedex-new", "new.bin", exported.to_str().unwrap()],
    );
    assert_eq!(fs::read(&exported).unwrap(), blob(3, 300));
}

// ---- 18. times in the far future -----------------------------------------------------------------

/// The year 3000, as a file made to win every comparison would date things.
fn year_3000() -> chrono::NaiveDateTime {
    time(32_503_680_000)
}

/// Every time in a record of deleted objects is a plausible one (before the year 2100).
fn assert_no_future_deletion_records(db: &kdbx::Database) {
    for (uuid, when) in &db.deleted_objects {
        assert!(
            when.is_none_or(|t| t < time(4_102_444_800)),
            "the record of {uuid} is dated {when:?}"
        );
    }
}

/// A pair whose file another program has rewritten with the entry "one" deleted, by a record
/// dated the year 3000. A, which has not seen it, edits "one" at `edit_time`, then merges the file
/// at second 4000 and saves at 4001. Returns what the merge said and the saved file.
fn merge_a_year_3000_deletion(edit_time: i64) -> (vault::MergeSummary, kdbx::Database, Vault) {
    let Pair {
        dir: _dir,
        path,
        mut a,
        ..
    } = pair(one_entry);
    rewrite_file(&path, 3500, |db| {
        let id = db.iter_all_entries().next().unwrap().id();
        db.entry_mut(id).unwrap().remove();
        db.deleted_objects.insert(id.uuid(), Some(year_3000()));
    });
    at(edit_time, || set_password(&mut a, "one", "edited"));
    let summary = at(4000, || a.merge_from_file())
        .unwrap()
        .expect("the file changed");
    at(4001, || a.save()).unwrap();
    let saved = kdbx::open(&fs::read(&path).unwrap(), &creds()).unwrap();
    (summary, saved, a)
}

/// Rule: a deletion record dated the year 3000 deletes nothing, whatever the entry was edited at:
/// a deletion is never believed on the strength of a time that is not believed (it is counted in
/// `implausible_times`), and no record for a living entry is kept.
#[test]
fn a_deletion_record_from_the_year_3000_deletes_nothing() {
    for edit_time in [3000, 5000] {
        let (summary, saved, a) = merge_a_year_3000_deletion(edit_time);
        assert_eq!(
            summary.implausible_times, 1,
            "edit at {edit_time}: {summary:?}"
        );
        assert!(summary.warnings >= 1, "{summary:?}");
        assert_eq!(
            summary.entries_deleted, 0,
            "edit at {edit_time}: {summary:?}"
        );
        assert_eq!(all_titles(&a), ["one"]);
        assert_eq!(password(&a, "one"), "edited");
        assert_eq!(
            saved.iter_all_entries().count(),
            1,
            "the entry is in the file"
        );
        assert_no_future_deletion_records(&saved);
    }
}

/// Rule: a merge whose only news is that a time of the file was not believed is not empty:
/// `is_empty()` is false when `implausible_times > 0`, though nothing changed (`changes()` is 0).
#[test]
fn an_implausible_time_alone_makes_a_merge_not_empty() {
    let Pair {
        dir: _dir,
        path,
        mut a,
        ..
    } = pair(one_entry);
    rewrite_file(&path, 3500, |db| {
        // a record for something that does not exist
        db.deleted_objects
            .insert(kdbx::db::EntryId::new().uuid(), Some(year_3000()));
    });
    let summary = at(4000, || a.merge_from_file())
        .unwrap()
        .expect("the file changed");
    assert_eq!(summary.implausible_times, 1);
    assert_eq!(summary.changes(), 0, "{summary:?}");
    assert!(summary.conflicts.is_empty());
    assert!(!summary.is_empty(), "{summary:?}");
    // the vault holds the record, which is not rewritten, and the file holds it too: a vault
    // that merges the same time again counts nothing
    // without a far time, the same kind of merge is empty
    rewrite_file(&path, 3600, |db| {
        db.deleted_objects.clear();
        db.deleted_objects
            .insert(kdbx::db::EntryId::new().uuid(), Some(time(3500)));
    });
    let summary = at(4001, || a.merge_from_file())
        .unwrap()
        .expect("the file changed");
    assert_eq!(summary.implausible_times, 0);
    assert!(summary.is_empty(), "{summary:?}");
}

/// A pair whose file another program has rewritten: `change` edits the raw database at second
/// 3500. Returns the vault that has not seen it.
fn pair_with_rewritten_file(
    setup: impl FnOnce(&mut Vault),
    change: impl FnOnce(&mut kdbx::Database),
) -> (TempDir, Vault) {
    let Pair { dir, path, a, .. } = pair(setup);
    rewrite_file(&path, 3500, change);
    (dir, a)
}

/// Rule: a last modification of the file in the year 3000 loses to a local edit of ANY time (it
/// counts as older than every real time): the vault's version is the entry, the file's is in its
/// history as the loser of a conflict, and nothing is rewritten. It loses to the version the
/// vault had before any edit too.
#[test]
fn a_far_future_modification_in_the_file_loses_to_a_local_edit_of_any_time() {
    for edit_time in [Some(3000), Some(5000), None] {
        let (_dir, mut a) = pair_with_rewritten_file(one_entry, |db| {
            let id = db.iter_all_entries().next().unwrap().id();
            let mut entry = db.entry_mut(id).unwrap();
            entry.edit_tracking(|e| e.set_protected("Password", "theirs"));
            entry.times.last_modification = Some(year_3000());
        });
        let (mine, other) = match edit_time {
            Some(t) => {
                at(t, || set_password(&mut a, "one", "mine"));
                ("mine", "theirs")
            }
            None => ("p0", "theirs"),
        };
        let summary = at(4000, || a.merge_from_file())
            .unwrap()
            .expect("the file changed");
        assert_eq!(
            summary.implausible_times, 1,
            "edit at {edit_time:?}: {summary:?}"
        );
        assert_eq!(summary.conflicts, [eid(&a, "one")], "edit at {edit_time:?}");
        assert_eq!(password(&a, "one"), mine, "edit at {edit_time:?}");
        assert!(
            history_passwords(&a, "one").contains(&other.to_string()),
            "edit at {edit_time:?}: the file's version is filed"
        );
        // the modification time that the vault holds is a real one, not the file's
        let modified = current(&a, eid(&a, "one")).modified.unwrap();
        assert!(modified <= 5000, "edit at {edit_time:?}: {modified}");
    }
}

/// Rule: the same for a location change: a move dated the year 3000 loses to a local move of any
/// time, and the entry keeps the real time of the move.
#[test]
fn a_far_future_move_in_the_file_loses_to_a_local_move_of_any_time() {
    for move_time in [3000, 5000] {
        let (_dir, mut a) = pair_with_rewritten_file(entry_and_two_groups, |db| {
            let id = db
                .iter_all_entries()
                .find(|e| e.get("Title") == Some("one"))
                .unwrap()
                .id();
            let g1 = db.iter_all_groups().find(|g| g.name == "G1").unwrap().id();
            let mut entry = db.entry_mut(id).unwrap();
            entry.move_to(g1).unwrap();
            entry.times.location_changed = Some(year_3000());
        });
        at(move_time, || {
            let (id, to) = (eid(&a, "one"), gid(&a, "G2"));
            a.move_entry(id, to).unwrap();
        });
        let summary = at(4000, || a.merge_from_file())
            .unwrap()
            .expect("the file changed");
        assert_eq!(
            summary.implausible_times, 1,
            "move at {move_time}: {summary:?}"
        );
        assert_eq!(
            group_of(&a, "one"),
            gid(&a, "G2"),
            "move at {move_time}: the real move decides"
        );
    }
}

/// The reviewer's scenario at vault level: an entry dated the year 3000 that is held in MEMORY
/// (the base file was written by a program with a wrong clock) loses to a real edit made
/// elsewhere. B holds the far-future entry, A edits the password at a real time and saves; B
/// merges (and saves what it must), A merges, B merges again: both end with the real edit as the
/// entry and the far-future version in the history, and the third exchange writes nothing.
#[test]
fn a_far_future_entry_held_in_memory_loses_to_the_real_edit_made_elsewhere() {
    let bytes = base_raw(|db| {
        let root = db.root().id();
        let mut g = db.group_mut(root).unwrap();
        let mut e = g.add_entry();
        e.set_unprotected("Title", "far");
        e.set_protected("Password", "p0");
        e.times.last_modification = Some(year_3000());
    });
    let Pair {
        dir: _d,
        path,
        mut a,
        mut b,
    } = pair_from(&bytes);
    assert_eq!(password(&b, "far"), "p0");
    at(2000, || set_password(&mut a, "far", "pa"));
    at(SAVE_T, || a.save().unwrap());

    // exchange 1: B (which has not changed anything) takes the real edit
    let summary = at(SAVE_T + 1, || b.merge_from_file()).unwrap().unwrap();
    assert_eq!(password(&b, "far"), "pa");
    assert!(
        history_passwords(&b, "far").contains(&"p0".to_string()),
        "the far-future version is in the history: {:?}",
        history_passwords(&b, "far")
    );
    assert!(summary.conflicts.is_empty(), "no conflict: {summary:?}");
    if b.is_dirty() {
        at(SAVE_T + 2, || b.save().unwrap());
    }
    assert!(!b.is_dirty());

    // exchange 2: A merges what B wrote
    at(SAVE_T + 3, || a.merge_from_file()).unwrap();
    assert_eq!(password(&a, "far"), "pa");
    assert!(history_passwords(&a, "far").contains(&"p0".to_string()));
    if a.is_dirty() {
        at(SAVE_T + 4, || a.save().unwrap());
    }
    assert!(!a.is_dirty());

    // exchange 3: B merges again; nothing is written any more
    let before = fs::read(&path).unwrap();
    at(SAVE_T + 5, || b.merge_from_file()).unwrap();
    if b.is_dirty() {
        at(SAVE_T + 6, || b.save().unwrap());
    }
    assert!(!b.is_dirty());
    at(SAVE_T + 7, || a.merge_from_file()).unwrap();
    assert!(!a.is_dirty());
    let after = fs::read(&path).unwrap();
    assert_eq!(
        kdbx::open(&before, &creds())
            .unwrap()
            .iter_all_entries()
            .count(),
        kdbx::open(&after, &creds())
            .unwrap()
            .iter_all_entries()
            .count()
    );
    for v in [&a, &b] {
        assert_eq!(password(v, "far"), "pa");
        assert!(history_passwords(v, "far").contains(&"p0".to_string()));
    }
    assert_eq!(
        state(&a).content(),
        state(&b).content(),
        "the two ended with the same content"
    );
}

// ---- 19. what a merge costs ---------------------------------------------------------------------

/// Rule: the time of a merge grows with the size of the files, not with its square. The bounds
/// are generous (a debug build, a busy machine); the old merge needed 7.6 s in a release build
/// for the first of these. The times are printed (`--nocapture`).
const COST_ONE_ENTRY_BOUND: std::time::Duration = std::time::Duration::from_secs(3);
const COST_MANY_ENTRIES_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

/// One entry whose history holds 4000 versions, all of the same second (a file made to be slow, or
/// a clock that stood still): every version is compared with the others by time, and a merge that
/// compares them pairwise needs time in proportion to the square of their number.
#[test]
fn cost_one_entry_with_4000_history_versions_of_the_same_second() {
    const VERSIONS: usize = 4000;
    let base_bytes = base(one_entry);
    let mut a = Vault::from_bytes(&base_bytes, &creds()).unwrap();
    let mut db = kdbx::open(&base_bytes, &creds()).unwrap();
    at(3000, || {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected("Title", "many versions");
        let mut history = kdbx::db::History::default();
        for i in 0..VERSIONS {
            let mut version = (*entry).clone();
            version.set_unprotected("Notes", format!("v{i}"));
            history.add_entry(version);
        }
        entry.history = Some(history);
    });
    let disk = kdbx::save(&db, &creds()).unwrap();

    let start = std::time::Instant::now();
    let summary = a.merge_bytes(&disk).unwrap().expect("a changed file");
    let elapsed = start.elapsed();
    eprintln!(
        "cost: 1 entry x {VERSIONS} versions of one second: merge_bytes {elapsed:?} ({} bytes)",
        disk.len()
    );
    assert!(elapsed < COST_ONE_ENTRY_BOUND, "{elapsed:?}");
    assert_eq!(summary.entries_added, 1, "{summary:?}");
    assert!(summary.conflicts.is_empty(), "{summary:?}");
    assert_eq!(all_titles(&a), ["many versions", "one"]);
    // the history limit of the database (10) applies to the entry that came in
    let id = eid(&a, "many versions");
    assert_eq!(history(&a, id).len(), 10);
}

/// Rule: the same for a database of realistic size: 5000 entries with 10 history versions each, of
/// which another program changed one.
#[test]
fn cost_5000_entries_with_10_versions_each() {
    const ENTRIES: usize = 5000;
    let base_bytes = base_raw(|db| {
        for i in 0..ENTRIES {
            let mut root = db.root_mut();
            let mut entry = root.add_entry();
            entry.set_unprotected("Title", format!("t{i}"));
            entry.set_protected("Password", format!("p{i}"));
            let mut history = kdbx::db::History::default();
            for k in 0..10 {
                let mut version = (*entry).clone();
                version.times.last_modification = Some(time(500 + k));
                version.set_unprotected("Notes", format!("v{k}"));
                history.add_entry(version);
            }
            entry.history = Some(history);
        }
    });
    let mut a = Vault::from_bytes(&base_bytes, &creds()).unwrap();
    let mut other = kdbx::open(&base_bytes, &creds()).unwrap();
    at(3000, || edit_first_entry(&mut other, "x"));
    let disk = kdbx::save(&other, &creds()).unwrap();

    let start = std::time::Instant::now();
    let summary = a.merge_bytes(&disk).unwrap().expect("a changed file");
    let elapsed = start.elapsed();
    eprintln!(
        "cost: {ENTRIES} entries x 10 versions: merge_bytes {elapsed:?} ({} bytes), {summary:?}",
        disk.len()
    );
    assert!(elapsed < COST_MANY_ENTRIES_BOUND, "{elapsed:?}");
    assert_eq!(summary.entries_updated, 1, "{summary:?}");
    assert_eq!(summary.changes(), 1, "{summary:?}");
    assert!(summary.conflicts.is_empty(), "{summary:?}");
}

/// Rule: an attachment of 20 MB that ten versions of an entry share is hashed once per merge, not
/// once per version: the merge of a file in which another program changed the entry costs a
/// fraction of a second (it cost 339 ms in release when every version was hashed again; the bound
/// is generous, for a debug build).
#[test]
fn cost_a_big_attachment_shared_by_ten_versions() {
    const SIZE: usize = 20 * 1024 * 1024;
    let base_bytes = base(|v| {
        v.set_history_limits(HistoryLimits::new(None, None));
        one_entry(v);
        let id = eid(v, "one");
        v.add_attachment(id, "big.bin", &blob(7, SIZE)).unwrap();
        for i in 0..9 {
            at(BASE_T + 1 + i, || set_password(v, "one", &format!("q{i}")));
        }
    });
    let mut a = Vault::from_bytes(&base_bytes, &creds()).unwrap();
    assert_eq!(history_passwords(&a, "one").len(), 10);
    let mut other = kdbx::open(&base_bytes, &creds()).unwrap();
    at(3000, || edit_first_entry(&mut other, "x"));
    let disk = kdbx::save(&other, &creds()).unwrap();

    let start = std::time::Instant::now();
    let summary = a.merge_bytes(&disk).unwrap().expect("a changed file");
    let elapsed = start.elapsed();
    eprintln!("cost: 10 versions sharing 20 MB: merge_bytes {elapsed:?}, {summary:?}");
    assert!(elapsed < std::time::Duration::from_secs(20), "{elapsed:?}");
    assert_eq!(summary.entries_updated, 1, "{summary:?}");
    assert!(summary.conflicts.is_empty(), "{summary:?}");
}

// ---- 20. what the merge tells ---------------------------------------------------------------------

/// Rule: a search finds what a merge brought: the index of the vault is not stale after it.
#[test]
fn a_search_finds_what_a_merge_brought() {
    let mut pair = pair(one_entry);
    assert_eq!(pair.b.search("zebra").len(), 0);
    at(2000, || pair.a.add_simple("zebra", "u", "p"));
    at(SAVE_T, || pair.a.save().unwrap());
    let summary = pair.b.merge_from_file().unwrap().unwrap();
    assert!(!pair.b.is_dirty());
    assert_eq!(summary.entries_added, 1);
    assert_eq!(pair.b.search("zebra").len(), 1);
    // and what it deleted is no longer found
    at(2001, || {
        let id = eid(&pair.a, "zebra");
        pair.a.delete_entry_permanently(id).unwrap();
    });
    at(SAVE_T + 1, || pair.a.save().unwrap());
    pair.b.merge_from_file().unwrap().unwrap();
    assert_eq!(pair.b.search("zebra").len(), 0);
}

/// Two files of one database with the history limit 3, as another program may leave them: the
/// entry "one" has six versions (500 to 505) in the first and its newest three in the second (what
/// a vault that cut it keeps); "two" is the same in both. Returns `(six, three)`.
fn six_versions_and_the_newest_three() -> (Vec<u8>, Vec<u8>) {
    let six = base_raw(|db| {
        db.meta.history_max_items = Some(3);
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected("Title", "one");
        entry.set_protected("Password", "p");
        let mut history = kdbx::db::History::default();
        for k in 0..6 {
            let mut version = (*entry).clone();
            version.times.last_modification = Some(time(500 + k));
            version.set_unprotected("Notes", format!("v{k}"));
            history.add_entry(version);
        }
        entry.history = Some(history);
        let mut two = root.add_entry();
        two.set_unprotected("Title", "two");
        two.set_protected("Password", "p");
    });
    let mut db = kdbx::open(&six, &creds()).unwrap();
    let id = db
        .iter_all_entries()
        .find(|e| e.get("Title") == Some("one"))
        .unwrap()
        .id();
    let mut trimmed = kdbx::db::History::default();
    for version in db
        .entry(id)
        .unwrap()
        .history
        .as_ref()
        .unwrap()
        .get_entries()
        .iter()
        .skip(3)
    {
        trimmed.add_entry(version.clone());
    }
    db.entry_mut(id).unwrap().history = Some(trimmed);
    (six, kdbx::save(&db, &creds()).unwrap())
}

/// Rule: an update that the history limits undid is not counted. The vault holds the newest three
/// versions of an entry; the file, which another program changed in "two", still has six of "one"
/// under the same limit of three. The union is cut back to the vault's three, so the merge
/// updated `two` and nothing else: `entries_updated` and `changes()` are 1.
#[test]
fn an_update_that_the_history_limit_undid_is_not_counted() {
    let (six, three) = six_versions_and_the_newest_three();
    let Pair {
        dir: _dir,
        path,
        mut a,
        ..
    } = pair_from(&three);
    assert_eq!(history(&a, eid(&a, "one")).len(), 3);
    let before = state(&a);
    fs::write(&path, &six).unwrap();
    rewrite_file(&path, 3000, |db| {
        let id = db
            .iter_all_entries()
            .find(|e| e.get("Title") == Some("two"))
            .unwrap()
            .id();
        db.entry_mut(id)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected("Notes", "changed"));
    });
    let summary = a.merge_from_file().unwrap().expect("another file");
    assert_eq!(summary.entries_updated, 1, "{summary:?}");
    assert_eq!(summary.changes(), 1, "{summary:?}");
    assert!(summary.conflicts.is_empty(), "{summary:?}");
    assert!(!a.is_dirty(), "a clean vault stays clean");
    let after = state(&a);
    let one = eid(&a, "one");
    assert_eq!(after.entries[&one], before.entries[&one], "`one` as it was");
    assert_eq!(current(&a, eid(&a, "two")).notes, "changed");
}

/// Rule: a merge whose only difference is history versions that the limits then trim is empty:
/// `is_empty()`, `changes()` is 0, and a clean vault stays clean. Same files as above, nothing
/// else changed.
#[test]
fn a_merge_that_only_brings_history_versions_the_limits_trim_is_empty() {
    let (six, three) = six_versions_and_the_newest_three();
    let Pair {
        dir: _dir,
        path,
        mut a,
        ..
    } = pair_from(&three);
    let before = state(&a);
    fs::write(&path, &six).unwrap();
    let summary = a.merge_from_file().unwrap().expect("another file");
    assert!(summary.is_empty(), "{summary:?}");
    assert_eq!(summary.changes(), 0, "{summary:?}");
    assert!(!a.is_dirty(), "a clean vault stays clean");
    assert_eq!(state(&a), before, "nothing changed");
}

/// Rule: a vault that did not change an entry takes the other side's version of it without a
/// loser (it knows the version both started from), so the history that results is what the limit
/// makes of the union at once, and only real changes are counted. B edited "one" six times under a
/// limit of 10 (A's limit is 3, which it keeps: it has changes of its own). The first merge
/// updates "one" and its history is the newest three; a file that then changed only "two" gives
/// one update, the one of "two": the versions of "one" that come back every time and are cut every
/// time are not counted.
#[test]
fn merging_the_same_long_history_again_counts_only_real_changes() {
    let mut p = pair(|v| {
        limited_entry(3)(v);
        v.add_simple("two", "u", "p");
    });
    at(2000, || p.a.add_simple("unsaved", "u", "p")); // a vault with changes of its own
    at(2001, || {
        p.b.set_history_limits(HistoryLimits::new(Some(10), None))
    });
    for (i, t) in (2003..2015).step_by(2).enumerate() {
        at(t, || set_password(&mut p.b, "one", &format!("pb{i}")));
    }
    at(SAVE_T, || p.b.save().unwrap());

    let first = at(SAVE_T + 1, || p.a.merge_from_file()).unwrap().unwrap();
    assert_eq!(first.entries_updated, 1, "{first:?}");
    assert_eq!(first.changes(), 1, "{first:?}");
    assert_eq!(p.a.history_limits().max_items, Some(3), "its own limit");
    assert_eq!(password(&p.a, "one"), "pb5");
    let after_first = history_passwords(&p.a, "one");
    // (round 6: the version that the file's history holds as an old one, here A's own `p0`, is
    // protected from this merge's trimming, in place of the oldest of the others: the contents
    // the vault had are not trimmed on the spot just because another history holds them too)
    assert_eq!(
        after_first,
        ["p0", "pb3", "pb4"],
        "the vault's own version is kept by this merge, the oldest other version made room"
    );
    assert!(first.conflicts.is_empty(), "{first:?}");

    // the same file's history again: nothing of "one" is a change, only "two"
    at(SAVE_T + 2, || set_password(&mut p.b, "two", "x"));
    at(SAVE_T + 3, || p.b.save().unwrap());
    let second = at(SAVE_T + 4, || p.a.merge_from_file()).unwrap().unwrap();
    // (the protection of `p0` lasted one merge, and the file holds it: the limit now takes it
    // out in favour of the newer `pb2`, which is the one more change of "one" that counts here)
    assert_eq!(history_passwords(&p.a, "one"), ["pb2", "pb3", "pb4"]);
    assert_eq!(
        second.entries_updated, 2,
        "`two`, and `one` once more (the protected p0 gives way): {second:?}"
    );

    // from now on the history of "one" is what the limit makes of the union, every time
    at(SAVE_T + 5, || set_password(&mut p.b, "two", "y"));
    at(SAVE_T + 6, || p.b.save().unwrap());
    let third = at(SAVE_T + 7, || p.a.merge_from_file()).unwrap().unwrap();
    assert_eq!(
        third.entries_updated, 1,
        "only `two` was updated: {third:?}"
    );
    assert_eq!(third.changes(), 1, "{third:?}");
    assert_eq!(history_passwords(&p.a, "one"), ["pb2", "pb3", "pb4"]);
    assert_eq!(password(&p.a, "two"), "y");
}

/// Rule: a save that fails after the merge (here: the file cannot be replaced) leaves the merge in
/// memory, with its record; the vault is still dirty, and the next save, when the file can be
/// written, saves the union and keeps the other side's file as the backup.
#[cfg(unix)]
#[test]
fn a_save_that_fails_after_the_merge_keeps_the_merge_and_the_next_save_succeeds() {
    use std::os::unix::fs::PermissionsExt;
    let mut p = pair(one_entry);
    at(2000, || p.b.add_simple("from b", "u", "p"));
    at(SAVE_T, || p.b.save().unwrap());
    at(2001, || p.a.add_simple("from a", "u", "p"));
    fs::set_permissions(&p.path, fs::Permissions::from_mode(0o400)).unwrap();
    // the directory is read-only too: the file cannot be replaced by a rename
    fs::set_permissions(p.dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
    let result = at(SAVE_T + 1, || p.a.save());
    fs::set_permissions(p.dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&p.path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(result.is_err(), "{result:?}");
    assert_eq!(
        p.a.last_merge()
            .expect("the merge stays on record")
            .entries_added,
        1
    );
    assert!(p.a.is_dirty());
    assert_eq!(
        all_titles(&p.a),
        ["from a", "from b", "one"],
        "merged in memory"
    );

    let outcome = at(SAVE_T + 2, || p.a.save()).unwrap();
    assert_eq!(outcome, SaveOutcome::Saved);
    assert!(!p.a.is_dirty());
    assert!(p.a.last_merge().is_none(), "that file was merged already");
    let disk = Vault::open(&p.path, &creds()).unwrap();
    assert_eq!(all_titles(&disk), ["from a", "from b", "one"]);
    assert!(p.dir.join("db.kdbx.bak").exists(), "the backup of B's file");
}

/// Rule: `merge_bytes` clears the record of the last merge at its start, so also when it fails:
/// the record never describes an older merge than the call that was just made.
#[test]
fn merge_bytes_clears_the_merge_record_also_when_it_fails() {
    let mut pair = pair(one_entry);
    at(2000, || pair.a.add_simple("from a", "u", "p"));
    at(SAVE_T, || pair.a.save().unwrap());
    pair.b.merge_from_file().unwrap().unwrap();
    assert!(pair.b.last_merge().is_some());
    let result = pair.b.merge_bytes(b"this is not a database");
    assert!(matches!(result, Err(Error::DiskFile { .. })), "{result:?}");
    assert!(pair.b.last_merge().is_none(), "the failed call cleared it");
}

/// Rule: the message of `FileChanged` says that the file was not merged.
#[test]
fn the_message_of_file_changed_says_the_file_was_not_merged() {
    assert_eq!(
        Error::FileChanged.to_string(),
        "the file has changed on disk and was not merged"
    );
}

// ---- 21. the master key, depth, and what a merge points to --------------------------------------

/// Rule: when somebody changed the master key elsewhere to the same new key this vault has been
/// given since (`set_credentials`), the file is opened with the vault's current credentials once
/// the ones it was read with fail: the merge succeeds, both changes are present, and the saved
/// file has the new key.
#[test]
fn a_file_re_keyed_to_the_new_key_this_vault_has_too_is_merged() {
    let Pair {
        dir: _dir,
        path,
        mut a,
        mut b,
    } = pair(one_entry);
    at(2000, || {
        b.set_credentials(new_creds()).unwrap();
        b.add_simple("added by b", "u", "p");
    });
    at(SAVE_T, || b.save().unwrap());
    at(2001, || {
        a.set_credentials(new_creds()).unwrap();
        a.add_simple("added by a", "u", "p");
    });
    // the file no longer opens with what A read it with, but with what A has now
    assert!(kdbx::open(&fs::read(&path).unwrap(), &creds()).is_err());

    let outcome = at(SAVE_T + 1, || a.save()).unwrap();
    assert_eq!(outcome, SaveOutcome::Saved);
    assert_eq!(a.last_merge().unwrap().entries_added, 1);
    assert!(!a.is_dirty());
    let reopened = Vault::open(&path, &new_creds()).unwrap();
    assert_eq!(all_titles(&reopened), ["added by a", "added by b", "one"]);
    assert!(matches!(
        Vault::open(&path, &creds()),
        Err(Error::WrongCredentials)
    ));
}

/// Rule: the same through `merge_from_file`, and the two ways that still say `DiskKeyChanged`: a
/// vault with the old key, and a vault that was given a third key, neither of which opens the file.
#[test]
fn a_file_re_keyed_to_a_key_this_vault_does_not_have_is_still_disk_key_changed() {
    // the same new key: merge_from_file merges
    let mut same = pair(one_entry);
    at(2000, || same.b.set_credentials(new_creds()).unwrap());
    at(2001, || {
        same.b.add_simple("added by b", "u", "p");
    });
    at(SAVE_T, || same.b.save().unwrap());
    at(2002, || same.a.set_credentials(new_creds()).unwrap());
    let summary = same.a.merge_from_file().unwrap().expect("the file changed");
    assert_eq!(summary.entries_added, 1);
    assert_eq!(all_titles(&same.a), ["added by b", "one"]);

    // the old key: refused
    let (_dir, _path, _x, mut y) = key_changed_by_x();
    assert!(matches!(y.merge_from_file(), Err(Error::DiskKeyChanged)));
    assert!(y.is_dirty());

    // a third key: refused, and the vault is as it was
    let (_dir, path, _x, mut z) = key_changed_by_x();
    at(2002, || {
        z.set_credentials(Credentials::password("a third password"))
            .unwrap()
    });
    let before = state(&z);
    let file = fs::read(&path).unwrap();
    assert!(matches!(z.save(), Err(Error::DiskKeyChanged)));
    assert!(matches!(z.merge_from_file(), Err(Error::DiskKeyChanged)));
    assert!(z.last_merge().is_none());
    assert!(z.is_dirty());
    assert_eq!(state(&z), before);
    assert_eq!(fs::read(&path).unwrap(), file, "the file is untouched");
}

/// A pair whose vault A was opened with a depth limit of 3 (the root is level 1) and has an unsaved
/// change; B has the default options.
fn pair_with_a_shallow_vault(setup: impl FnOnce(&mut Vault)) -> Pair {
    let mut pair = pair(setup);
    let shallow = vault::OpenOptions::default().with_max_group_depth(3);
    pair.a = Vault::open_with(&pair.path, &creds(), &shallow).unwrap();
    at(2000, || {
        pair.a.add_simple("unsaved", "u", "p");
    });
    pair
}

/// Rule: a file that is nested deeper than the vault's `max_group_depth` allows is refused like
/// any file that asks for more than the vault's options (`DiskFile`, with `TooDeeplyNested` as
/// the reason), through every way in, and nothing changes: not the content, not the dirty flag, not
/// the record of the last merge, not the file, no backup.
#[test]
fn a_file_nested_deeper_than_the_vault_allows_is_refused_and_nothing_changes() {
    let mut pair = pair_with_a_shallow_vault(one_entry);
    at(2001, || {
        let mut parent = root(&pair.b);
        for name in ["L2", "L3", "L4", "L5"] {
            parent = pair.b.add_group(parent, NewGroup::new(name)).unwrap();
        }
    });
    at(SAVE_T, || pair.b.save().unwrap());
    let file = fs::read(&pair.path).unwrap();
    let before = state(&pair.a);
    assert_refused_and_nothing_changed(&mut pair, &before, &file, |e| {
        matches!(
            e,
            Error::DiskFile { reason } if matches!(**reason, Error::TooDeeplyNested { limit: 3 })
        )
    });
}

/// Rule: a merge whose result is nested deeper than the vault's `max_group_depth` although neither
/// side is, is refused with `TooDeeplyNested { limit }` (it could not be saved), through every way
/// in, and nothing changes. A moves group Q into P (three levels), B moves P into R (three levels);
/// both moves together make R, P, Q: four.
#[test]
fn a_merge_that_would_nest_groups_deeper_than_the_vault_allows_is_refused_and_nothing_changes() {
    let mut pair = pair_with_a_shallow_vault(|v| {
        let root = root(v);
        for name in ["P", "Q", "R"] {
            v.add_group(root, NewGroup::new(name)).unwrap();
        }
    });
    at(2001, || {
        let (q, p) = (gid(&pair.a, "Q"), gid(&pair.a, "P"));
        pair.a.move_group(q, p).unwrap();
    });
    at(2002, || {
        let (p, r) = (gid(&pair.b, "P"), gid(&pair.b, "R"));
        pair.b.move_group(p, r).unwrap();
    });
    at(SAVE_T, || pair.b.save().unwrap());
    let file = fs::read(&pair.path).unwrap();
    let before = state(&pair.a);
    assert_refused_and_nothing_changed(&mut pair, &before, &file, |e| {
        matches!(e, Error::TooDeeplyNested { limit: 3 })
    });
    // with room for four levels the same merge is made
    pair.a
        .set_open_options(vault::OpenOptions::default().with_max_group_depth(4));
    let summary = at(SAVE_T + 1, || pair.a.merge_from_file())
        .unwrap()
        .expect("the file changed");
    assert_eq!(summary.groups_moved, 1, "{summary:?}");
    let state = state(&pair.a);
    let (p, q, r) = (gid(&pair.a, "P"), gid(&pair.a, "Q"), gid(&pair.a, "R"));
    assert_eq!(state.groups[&q].1, Some(p));
    assert_eq!(state.groups[&p].1, Some(r));
}

/// Rule: after a merge, the metadata that points to a group the merge deleted does not point to
/// nothing: the group last selected and the group at the top of the view are cleared (the vault
/// has no call that reads them, so the serialised database says). The file's other side deleted
/// the group; this vault still had it as its last selection.
#[test]
fn a_merge_clears_the_last_selected_group_when_the_merge_deleted_that_group() {
    let mut gone = None;
    let base_bytes = base_raw(|db| {
        let mut root = db.root_mut();
        let uuid = {
            let mut group = root.add_group();
            group.name = "Gone".to_string();
            group.id().uuid()
        };
        root.add_group().name = "Stays".to_string();
        gone = Some(uuid);
        db.meta.last_selected_group = Some(uuid);
        db.meta.last_top_visible_group = Some(uuid);
    });
    let Pair {
        dir: _dir,
        path,
        mut a,
        mut b,
    } = pair_from(&base_bytes);
    let pointers = |vault: &Vault| {
        let db = kdbx::open(&vault.to_bytes().unwrap(), &creds()).unwrap();
        (db.meta.last_selected_group, db.meta.last_top_visible_group)
    };
    assert_eq!(pointers(&a), (gone, gone), "the vault points to the group");

    at(2000, || {
        let id = gid(&b, "Gone");
        b.delete_group_permanently(id).unwrap();
    });
    at(SAVE_T, || b.save().unwrap());
    let summary = at(SAVE_T + 1, || a.merge_from_file())
        .unwrap()
        .expect("the file changed");
    assert_eq!(summary.groups_deleted, 1, "{summary:?}");
    assert_eq!(
        pointers(&a),
        (None, None),
        "nothing is pointed to that is gone"
    );
    assert!(!a.is_dirty());
    // what is saved later has no stale pointer either
    at(2001, || {
        a.add_simple("later", "u", "p");
    });
    at(SAVE_T + 2, || a.save().unwrap());
    let saved = kdbx::open(&fs::read(&path).unwrap(), &creds()).unwrap();
    assert_eq!(saved.meta.last_selected_group, None);
    assert_eq!(saved.meta.last_top_visible_group, None);
}

// ---- 22. the bytes core, twice ------------------------------------------------------------------

/// Rule: the stored file may change again between the merge of a `prepare_save` and its commit (the
/// shell could not store the bytes, or somebody wrote meanwhile). The merge stays in memory; the
/// next `prepare_save` with the newer stored file merges that too, both writers' changes end up in
/// the bytes, and `last_merge` tells about the second merge only. (The file driver's
/// `FileChanged` when the file changes again during a save cannot be reached deterministically
/// through the public API: it needs a write between the re-inspection and the rename.)
#[test]
fn a_second_prepare_save_merges_the_file_that_changed_after_the_first_merge() {
    let original = base(one_entry);
    let mut a = Vault::from_bytes(&original, &creds()).unwrap();
    let mut b = Vault::from_bytes(&original, &creds()).unwrap();
    let mut c = Vault::from_bytes(&original, &creds()).unwrap();

    // B stores its change: disk1
    at(2000, || {
        b.add_simple("from b", "u", "p");
    });
    let by_b = b.prepare_save(Some(&original)).unwrap().unwrap();
    b.commit_saved(&by_b).unwrap();
    let disk1 = by_b.bytes().to_vec();

    // A has a change, and merges disk1 while preparing; the shell does not store the result
    at(2001, || {
        a.add_simple("from a", "u", "p");
    });
    let first = a.prepare_save(Some(&disk1)).unwrap().unwrap();
    assert_eq!(first.merge().expect("merged").entries_added, 1);
    assert_eq!(a.last_merge().unwrap().entries_added, 1);
    assert!(a.is_dirty(), "not committed");

    // meanwhile C stores its two entries on top of disk1: disk2
    at(2002, || {
        c.add_simple("from c1", "u", "p");
        c.add_simple("from c2", "u", "p");
    });
    let by_c = c.prepare_save(Some(&disk1)).unwrap().unwrap();
    c.commit_saved(&by_c).unwrap();
    let disk2 = by_c.bytes().to_vec();

    // A prepares again against the newer stored file
    let second = a.prepare_save(Some(&disk2)).unwrap().unwrap();
    let merged = second.merge().expect("the newer file was merged too");
    assert_eq!(
        merged.entries_added, 2,
        "the two of C, not B's again: {merged:?}"
    );
    assert_eq!(
        a.last_merge(),
        Some(merged),
        "the record is the second merge's"
    );
    let stored = Vault::from_bytes(second.bytes(), &creds()).unwrap();
    assert_eq!(
        all_titles(&stored),
        ["from a", "from b", "from c1", "from c2", "one"]
    );
    a.commit_saved(&second).unwrap();
    assert!(!a.is_dirty());
    assert!(a.prepare_save(Some(second.bytes())).unwrap().is_none());
    assert_eq!(
        all_titles(&a),
        ["from a", "from b", "from c1", "from c2", "one"]
    );
}

// ---- 14. the version both sides started from ---------------------------------------------------
//
// The vault remembers the state of every entry in the file it read or wrote last (the base). The
// times always decide which version is the entry. The base decides only how the loser is treated:
// a loser whose side did not change the entry since the base, to a winner that is strictly newer,
// is no conflict (another program edited the entry, the vault only reloads): the loser is put in
// the history like an ordinary edit, and the limits apply to it at once. Every other difference
// is a conflict as ever, and a file that is older than what the vault last read cannot roll
// anything back.

/// Rule: with a history limit of 0, a clean vault that reloads a file whose only change is an
/// edit of an entry holds no version over the limit afterwards, and a save has nothing to write;
/// also when the vault has changes of its own in other entries (it then writes them, and the file
/// has no version over the limit either).
#[test]
fn a_reload_of_an_entry_only_the_file_changed_leaves_no_version_over_a_limit_of_zero() {
    let mut p = pair(|v| {
        limited_entry(0)(v);
        v.add_simple("two", "user", "p0");
    });
    at(2001, || set_password(&mut p.b, "one", "pb"));
    at(SAVE_T, || p.b.save().unwrap());

    // clean: brought up to date, nothing over the limit, nothing to save
    let summary = at(SAVE_T + 1, || p.a.merge_from_file())
        .unwrap()
        .expect("the file changed");
    assert!(summary.conflicts.is_empty(), "{summary:?}");
    assert_eq!(summary.entries_updated, 1, "{summary:?}");
    assert_eq!(password(&p.a, "one"), "pb");
    assert!(history_passwords(&p.a, "one").is_empty());
    assert!(!p.a.is_dirty());
    assert_eq!(
        at(SAVE_T + 2, || p.a.save()).unwrap(),
        SaveOutcome::NothingToSave
    );

    // dirty in another entry: the same, and the save writes the other entry only
    let mut q = pair(|v| {
        limited_entry(0)(v);
        v.add_simple("two", "user", "p0");
    });
    at(2000, || set_password(&mut q.a, "two", "pa"));
    at(2001, || set_password(&mut q.b, "one", "pb"));
    at(SAVE_T, || q.b.save().unwrap());
    at(SAVE_T + 1, || q.a.save()).unwrap();
    let summary = q.a.last_merge().expect("merged").clone();
    assert!(summary.conflicts.is_empty(), "{summary:?}");
    let disk = Vault::open(&q.path, &creds()).unwrap();
    assert_eq!(password(&disk, "one"), "pb");
    assert_eq!(password(&disk, "two"), "pa");
    assert!(history_passwords(&disk, "one").is_empty());
    assert!(history_passwords(&disk, "two").is_empty());
}

/// Rule: an entry that this vault edited and put back to what the file had is unchanged; the
/// times still decide. When the restoring edit is older than the other side's edit, the other
/// side's edit is the entry and nothing is filed or reported, in both directions.
#[test]
fn an_entry_restored_to_the_content_of_the_file_takes_a_later_edit_without_a_conflict() {
    let (a_first, b_first) = both(
        one_entry,
        |v| {
            at(1998, || set_password(v, "one", "x"));
            at(1999, || set_password(v, "one", "p0"));
        },
        |v| at(2001, || set_password(v, "one", "pb")),
    );
    for out in [&a_first, &b_first] {
        assert!(out.summary().conflicts.is_empty(), "{:?}", out.summary());
        assert_eq!(password(&out.disk, "one"), "pb", "{:?} first", out.first);
    }
}

/// Rule: the same restoring edit made LATER than the other side's edit is, by the times, the
/// later edit: it is the entry, and the other side's edit is filed as the loser of a conflict (its
/// side did change the entry), in both directions.
#[test]
fn an_entry_restored_to_the_content_of_the_file_later_than_an_edit_wins_by_time() {
    let (a_first, b_first) = both(
        one_entry,
        |v| {
            at(2000, || set_password(v, "one", "x"));
            at(2004, || set_password(v, "one", "p0"));
        },
        |v| at(2001, || set_password(v, "one", "pb")),
    );
    for out in [&a_first, &b_first] {
        let disk = &out.disk;
        assert_eq!(password(disk, "one"), "p0", "{:?} first", out.first);
        assert!(history_passwords(disk, "one").contains(&"pb".to_string()));
        assert_eq!(out.summary().conflicts, [eid(disk, "one")]);
    }
}

/// Rule: an entry that both sides changed is a conflict as before, with the newer version the
/// entry and the other in the history, base or no base.
#[test]
fn an_entry_both_sides_changed_is_still_a_conflict_and_the_loser_is_filed() {
    let (a_first, b_first) = both(
        one_entry,
        |v| at(2000, || set_password(v, "one", "pa")),
        |v| at(2001, || set_password(v, "one", "pb")),
    );
    for out in [&a_first, &b_first] {
        assert_eq!(password(&out.disk, "one"), "pb");
        assert_eq!(history_passwords(&out.disk, "one"), ["p0", "pa"]);
        assert_eq!(out.summary().conflicts, [eid(&out.disk, "one")]);
    }
}

/// Rule: what a merge read becomes the base: an entry that this vault took from a file and did
/// not touch since is unchanged at the next merge, also when the save that followed the first
/// merge failed (the bytes were prepared and never stored) and the stored file was changed
/// again: the later edit of the file is an update, with no conflict.
#[test]
fn the_file_a_merge_read_is_the_base_of_the_next_merge() {
    let mut p = pair(|v| {
        one_entry(v);
        v.add_simple("two", "user", "p0");
    });
    at(2000, || set_password(&mut p.a, "two", "pa"));
    at(2001, || set_password(&mut p.b, "one", "pb"));
    at(SAVE_T, || p.b.save().unwrap());
    let disk1 = fs::read(&p.path).unwrap();

    // A prepares the bytes against the file B stored, and never stores them
    let first = at(SAVE_T + 1, || p.a.prepare_save(Some(&disk1)))
        .unwrap()
        .expect("A has changes");
    assert!(first.merge().unwrap().conflicts.is_empty());
    assert_eq!(password(&p.a, "one"), "pb");

    // B edits "one" again, later, and stores it
    at(2500, || set_password(&mut p.b, "one", "pb2"));
    at(SAVE_T + 2, || p.b.save().unwrap());
    let disk2 = fs::read(&p.path).unwrap();

    // A did not touch "one" after the first merge: the file's newer version is the entry
    let second = at(SAVE_T + 3, || p.a.prepare_save(Some(&disk2)))
        .unwrap()
        .expect("A has changes");
    let merged = second.merge().expect("merged");
    assert!(merged.conflicts.is_empty(), "{merged:?}");
    assert_eq!(password(&p.a, "one"), "pb2");
    assert_eq!(password(&p.a, "two"), "pa");
}

/// Rule: the same with `merge_from_file` in place of a failed save; and when the later edit of
/// the file has an OLDER time than the version the vault took (a clock that is behind), the
/// vault's version stays and the file's is filed as a conflict, as the times say.
#[test]
fn a_reload_makes_the_file_it_read_the_base_of_the_next_one() {
    for (second_at, newer) in [(2500, true), (1500, false)] {
        let mut p = pair(|v| {
            one_entry(v);
            v.add_simple("two", "user", "p0");
        });
        at(2000, || set_password(&mut p.a, "two", "pa"));
        at(2001, || set_password(&mut p.b, "one", "pb"));
        at(SAVE_T, || p.b.save().unwrap());
        let first = at(SAVE_T + 1, || p.a.merge_from_file()).unwrap().unwrap();
        assert!(first.conflicts.is_empty(), "{first:?}");
        at(second_at, || set_password(&mut p.b, "one", "pb2"));
        at(SAVE_T + 2, || p.b.save().unwrap());
        let second = at(SAVE_T + 3, || p.a.merge_from_file()).unwrap().unwrap();
        if newer {
            assert!(second.conflicts.is_empty(), "{second:?}");
            assert_eq!(password(&p.a, "one"), "pb2");
        } else {
            assert_eq!(second.conflicts, [eid(&p.a, "one")], "{second:?}");
            assert_eq!(
                password(&p.a, "one"),
                "pb",
                "the older file does not replace it"
            );
            assert!(history_passwords(&p.a, "one").contains(&"pb2".to_string()));
        }
        assert!(
            p.a.is_dirty(),
            "its own change to `two` is still to be saved"
        );
    }
}

/// Rule: what a vault saved is the base of its next merge: another program changes an entry the
/// vault saved, later than the vault's last edit of it; the vault did not touch the entry since
/// it saved, so the file's version is the entry, with no conflict. A change dated EARLIER than
/// the vault's edit (a clock that was behind) does not replace it: the times decide, and the
/// file's version is filed as a conflict.
#[test]
fn what_a_vault_saved_is_the_base_of_its_next_merge() {
    for (written_at, newer) in [(2500, true), (1500, false)] {
        let Pair {
            dir: _dir,
            path,
            mut a,
            ..
        } = pair(one_entry);
        at(2000, || set_password(&mut a, "one", "pa"));
        at(SAVE_T, || a.save().unwrap());
        rewrite_file(&path, written_at, |db| edit_first_entry(db, "theirs"));
        let summary = at(SAVE_T + 2, || a.merge_from_file())
            .unwrap()
            .expect("the other program's file");
        let id = eid(&a, "one");
        if newer {
            assert!(summary.conflicts.is_empty(), "{summary:?}");
            assert_eq!(current(&a, id).notes, "theirs");
            assert!(!a.is_dirty());
        } else {
            assert_eq!(summary.conflicts, [id], "{summary:?}");
            assert_eq!(
                current(&a, id).notes,
                "",
                "the older file does not replace it"
            );
        }
    }
}

/// Rule: deletions are decided by the times alone, whatever the vault knows of the base: an entry
/// that was only moved here, after the other side deleted it, stays (the move is the later
/// touch); one that was moved before the deletion is deleted.
#[test]
fn an_entry_only_moved_here_after_the_others_deletion_stays() {
    for (moved_at, stays) in [(2002, true), (2000, false)] {
        let (a_first, b_first) = both(
            entry_and_two_groups,
            |v| {
                at(moved_at, || {
                    let (id, to) = (eid(v, "one"), gid(v, "G1"));
                    v.move_entry(id, to).unwrap();
                })
            },
            |v| {
                at(2001, || {
                    let id = eid(v, "one");
                    v.delete_entry_permanently(id).unwrap();
                })
            },
        );
        for out in [&a_first, &b_first] {
            assert_eq!(
                all_titles(&out.disk).contains(&"one".to_string()),
                stays,
                "moved at {moved_at}, {:?} first: {:?}",
                out.first,
                all_titles(&out.disk)
            );
        }
    }
}

/// Rule: the other way round, an entry deleted here that the file changed is kept with the
/// file's change when the change is newer than the deletion (the rule as it was: our deletion
/// of an entry the other side changed is judged by the times).
#[test]
fn an_entry_deleted_here_and_changed_in_the_file_is_judged_by_the_times() {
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
        assert_eq!(password(&out.disk, "one"), "edited", "{:?}", out.first);
    }
}

/// Rule: a vault that has no path (a shell that stores the bytes itself) knows the base as well:
/// `merge_bytes` takes the other side's edit of an entry this vault did not change, and files
/// the loser of an entry both changed.
#[test]
fn a_vault_with_no_path_knows_its_base_too() {
    let base_bytes = base(one_entry);
    let theirs = {
        let mut other = Vault::from_bytes(&base_bytes, &creds()).unwrap();
        at(2001, || {
            set_password(&mut other, "one", "pb");
            other.add_simple("two", "user", "p0");
        });
        other.to_bytes().unwrap()
    };
    // it changed another entry only: the file's edit of "one" is taken, with no conflict
    let mut quiet = Vault::from_bytes(&base_bytes, &creds()).unwrap();
    at(2002, || quiet.add_simple("three", "user", "p0"));
    let summary = at(SAVE_T, || quiet.merge_bytes(&theirs))
        .unwrap()
        .expect("another file");
    assert!(summary.conflicts.is_empty(), "{summary:?}");
    assert_eq!(password(&quiet, "one"), "pb");
    assert_eq!(all_titles(&quiet), ["one", "three", "two"]);

    // it changed "one" too, and later: a conflict, its own version wins
    let mut busy = Vault::from_bytes(&base_bytes, &creds()).unwrap();
    at(2002, || set_password(&mut busy, "one", "pa"));
    let summary = at(SAVE_T, || busy.merge_bytes(&theirs))
        .unwrap()
        .expect("another file");
    assert_eq!(summary.conflicts, [eid(&busy, "one")], "{summary:?}");
    assert_eq!(password(&busy, "one"), "pa");
    assert_eq!(history_passwords(&busy, "one"), ["p0", "pb"]);
}

/// Rule: a key derivation, cipher or compression that another program changed is adopted and
/// said so in the summary; a merge that changes none says nothing; a weaker setting is kept too.
#[test]
fn the_summary_says_when_the_protection_of_the_file_was_taken_over() {
    let Pair {
        dir: _dir,
        path,
        mut a,
        ..
    } = pair(one_entry);
    // a file that differs in the entries only
    rewrite_file(&path, 3000, |db| edit_first_entry(db, "theirs"));
    let plain = at(4000, || a.merge_from_file()).unwrap().expect("changed");
    assert!(!plain.protection_adopted, "{plain:?}");

    rewrite_file(&path, 5000, |db| {
        another_programs_taste(db);
        edit_first_entry(db, "theirs again");
    });
    let changed = at(6000, || a.merge_from_file()).unwrap().expect("changed");
    assert!(changed.protection_adopted, "{changed:?}");
    assert!(!changed.is_empty(), "{changed:?}");
    assert!(a.last_merge().unwrap().protection_adopted);

    // the same settings again: not said again
    rewrite_file(&path, 7000, |db| edit_first_entry(db, "and again"));
    let same = at(8000, || a.merge_from_file()).unwrap().expect("changed");
    assert!(!same.protection_adopted, "{same:?}");
}

// ---- 23. a file that is older than what the vault last read -------------------------------------
//
// A device that never saw the vault's last save writes its copy on the path without merging (a
// sync client resolving a conflict, a restored backup, an "overwrite"). The vault must not lose
// what it saved to it: the times decide the entry, and a version the history holds is never filed
// again.

fn two_entries_for_a_stale_copy(v: &mut Vault) {
    one_entry(v);
    v.add_simple("two", "user", "p0");
}

/// A saves an edit of "one"; the file is then replaced by an OLDER copy that has an edit of "two"
/// only. The merge brings "two" in, and "one" stays as A saved it: nothing is filed (the base
/// version is in its history already), nothing is a conflict, and A, whose save the copy lacks,
/// has still to write it.
#[test]
fn an_older_copy_does_not_roll_back_a_saved_edit() {
    let Pair {
        dir: _d,
        path,
        mut a,
        mut b,
    } = pair(two_entries_for_a_stale_copy);
    at(2000, || set_password(&mut a, "one", "pa"));
    at(SAVE_T, || a.save().unwrap());
    at(3000, || set_password(&mut b, "two", "pb"));
    let stale = at(3001, || b.to_bytes().unwrap());
    fs::write(&path, &stale).unwrap();
    let summary = at(SAVE_T + 2, || a.merge_from_file()).unwrap().unwrap();
    assert_eq!(password(&a, "one"), "pa");
    assert_eq!(history_passwords(&a, "one"), ["p0"]);
    assert_eq!(password(&a, "two"), "pb");
    assert!(summary.conflicts.is_empty(), "{summary:?}");
    assert_eq!(summary.entries_updated, 1, "{summary:?}");
    assert!(
        a.is_dirty(),
        "the copy lacks A's saved edit: A has to write it again"
    );
    // and the next save writes it back
    at(SAVE_T + 3, || a.save().unwrap());
    let disk = Vault::open(&path, &creds()).unwrap();
    assert_eq!(password(&disk, "one"), "pa");
    assert_eq!(password(&disk, "two"), "pb");
}

/// The same with a deletion: the stale device deleted "one" at 1500, before A's edit at 2000.
/// A deletion older than the last edit of the entry does not delete it.
#[test]
fn a_stale_deletion_older_than_a_saved_edit_does_not_delete_the_entry() {
    let Pair {
        dir: _d,
        path,
        mut a,
        mut b,
    } = pair(two_entries_for_a_stale_copy);
    at(1500, || {
        let id = eid(&b, "one");
        b.delete_entry_permanently(id).unwrap();
    });
    at(2000, || set_password(&mut a, "one", "pa"));
    at(SAVE_T, || a.save().unwrap());
    let stale = at(3001, || b.to_bytes().unwrap());
    fs::write(&path, &stale).unwrap();
    let summary = at(SAVE_T + 2, || a.merge_from_file()).unwrap().unwrap();
    assert_eq!(all_titles(&a), ["one", "two"], "{summary:?}");
    assert_eq!(password(&a, "one"), "pa");
    assert_eq!(summary.entries_deleted, 0, "{summary:?}");
}

/// Three devices: D edits "one" and saves; A (clean) picks that up; C, which never saw D's save,
/// edits "two" and its copy replaces the file. A picks C's file up: D's edit of "one", which
/// neither A nor C touched, stays the entry.
#[test]
fn a_stale_third_device_does_not_roll_back_another_devices_edit() {
    let Pair {
        dir: _d,
        path,
        mut a,
        b: mut d,
    } = pair(two_entries_for_a_stale_copy);
    let original = fs::read(&path).unwrap();
    let mut c = Vault::from_bytes(&original, &creds()).unwrap();
    at(2001, || set_password(&mut d, "one", "pd"));
    at(SAVE_T, || d.save().unwrap());
    at(SAVE_T + 1, || a.merge_from_file()).unwrap().unwrap();
    assert_eq!(password(&a, "one"), "pd");
    at(3000, || set_password(&mut c, "two", "pc"));
    let stale = at(3001, || c.to_bytes().unwrap());
    fs::write(&path, &stale).unwrap();
    let summary = at(SAVE_T + 2, || a.merge_from_file()).unwrap().unwrap();
    assert_eq!(password(&a, "one"), "pd");
    assert_eq!(history_passwords(&a, "one"), ["p0"]);
    assert_eq!(password(&a, "two"), "pc");
    assert!(summary.conflicts.is_empty(), "{summary:?}");
}

/// A stale device edits the SAME entry later than A did (A has not changed it since it saved).
/// The later edit is the entry, as the times say; A's saved version is not lost: it is in the
/// history, as an ordinary edit puts it there, and no conflict is reported. With a history limit
/// of 0 a version replaced like this is not kept (nothing is protected from the limit).
#[test]
fn a_stale_edit_of_the_same_entry_leaves_the_other_version_in_the_history() {
    for (limit, kept) in [(10u32, true), (0, false)] {
        let Pair {
            dir: _d,
            path,
            mut a,
            mut b,
        } = pair(|v| {
            limited_entry(limit)(v);
            v.add_simple("two", "user", "p0");
        });
        at(2000, || set_password(&mut a, "one", "pa"));
        at(SAVE_T, || a.save().unwrap());
        at(3001, || set_password(&mut b, "one", "pb"));
        let stale = at(3002, || b.to_bytes().unwrap());
        fs::write(&path, &stale).unwrap();
        let summary = at(SAVE_T + 2, || a.merge_from_file()).unwrap().unwrap();
        assert_eq!(password(&a, "one"), "pb", "limit {limit}");
        assert_eq!(
            history_passwords(&a, "one").contains(&"pa".to_string()),
            kept,
            "limit {limit}: {:?}",
            history_passwords(&a, "one")
        );
        assert!(summary.conflicts.is_empty(), "{summary:?}");
        assert_eq!(summary.entries_updated, 1, "{summary:?}");
    }
}

/// A file whose entry is dated in the year 3000, re-saved unchanged by another program: the
/// merge of that copy is empty, and so is every later one.
#[test]
fn an_identical_copy_with_a_far_future_entry_time_is_an_empty_merge() {
    let bytes = base_raw(|db| {
        let root = db.root().id();
        let mut g = db.group_mut(root).unwrap();
        let mut e = g.add_entry();
        e.set_unprotected("Title", "far");
        e.times.last_modification = Some(year_3000());
    });
    let Pair {
        dir: _d,
        path,
        mut a,
        ..
    } = pair_from(&bytes);
    for (written, merged_at) in [(3500, 4000), (3600, 4001)] {
        rewrite_file(&path, written, |_db| {});
        let summary = at(merged_at, || a.merge_from_file()).unwrap().unwrap();
        assert!(summary.is_empty(), "{summary:?}");
        assert_eq!(summary.implausible_times, 0);
        assert!(!a.is_dirty());
    }
}

/// A group that another program dated in the year 3000 and changed is never taken (a time that is
/// not believed counts as older than every real time): the vault's group beats the file's, so the
/// vault has something the file lacks and writes it, once. Then the file holds the real group, and
/// merges of the file, re-saved without a change, update nothing and leave the vault clean.
#[test]
fn a_far_future_group_is_never_taken_and_the_vault_repairs_the_file_once() {
    let Pair {
        dir: _d,
        path,
        mut a,
        ..
    } = pair(|v| {
        v.add_group(v.groups().root.id, NewGroup::new("G")).unwrap();
    });
    rewrite_file(&path, 3500, |db| {
        let g = db.iter_all_groups().find(|g| g.name == "G").unwrap().id();
        let mut g = db.group_mut(g).unwrap();
        g.notes = Some("theirs".into());
        g.times.last_modification = Some(year_3000());
    });
    let first = at(4000, || a.merge_from_file()).unwrap().unwrap();
    assert_eq!(first.groups_updated, 0, "{first:?}");
    assert_eq!(first.implausible_times, 1, "{first:?}");
    assert!(
        a.is_dirty(),
        "the file has the group of the far future, the vault the real one"
    );
    at(4001, || a.save().unwrap());
    let saved = kdbx::open(&fs::read(&path).unwrap(), &creds()).unwrap();
    let group = saved.iter_all_groups().find(|g| g.name == "G").unwrap();
    assert_eq!(group.notes, None, "the real group is in the file");
    assert!(group.times.last_modification.unwrap() < time(4_102_444_800));
    for (written, merged_at) in [(3600, 4002), (3700, 4003), (3800, 9000)] {
        rewrite_file(&path, written, |_db| {});
        let again = at(merged_at, || a.merge_from_file()).unwrap().unwrap();
        assert_eq!(again.groups_updated, 0, "{again:?}");
        assert_eq!(again.implausible_times, 0, "{again:?}");
        assert!(again.conflicts.is_empty(), "{again:?}");
        assert!(!a.is_dirty());
    }
}

// ---- 24. the loser of an ordinary reload is kept too ------------------------------------------------

fn set_notes(vault: &mut Vault, title: &str, notes: &str) {
    let id = eid(vault, title);
    assert!(
        vault
            .update_entry(id, EntryChanges::new().with_notes(notes))
            .unwrap()
    );
}

/// A saves a new password of "one". A stale device B, which never saw it, edits the notes of "one"
/// `limit + 1` times at later times from the old version, and its bytes replace the file. A
/// merges: the times say B's version is the entry, which is no conflict (A has not changed "one"
/// since it saved), but A's password is a version that nobody else has seen: it is filed and kept
/// from this merge's trimming, for every limit but 0. The vault is NOT clean (the version is in
/// memory only until a save writes it); the save writes it, and nothing is written for ever
/// after: the vaults do not ping-pong. The next ordinary edit applies the limit.
#[test]
fn a_stale_device_with_several_edits_does_not_drop_an_unseen_password_change() {
    for limit in [1u32, 2, 3] {
        let Pair {
            dir: _d,
            path,
            mut a,
            b: mut stale_device,
        } = pair(|v| {
            limited_entry(limit)(v);
            v.add_simple("two", "user", "p0");
        });
        at(2000, || set_password(&mut a, "one", "pa"));
        at(SAVE_T, || a.save().unwrap());
        for k in 0..=limit {
            at(3001 + 2 * i64::from(k), || {
                set_notes(&mut stale_device, "one", &format!("nb{k}"))
            });
        }
        let stale = at(3100, || stale_device.to_bytes().unwrap());
        fs::write(&path, &stale).unwrap();

        // exchange 1: A merges the stale file
        let summary = at(SAVE_T + 2, || a.merge_from_file()).unwrap().unwrap();
        assert_eq!(current(&a, eid(&a, "one")).notes, format!("nb{limit}"));
        let history = history_passwords(&a, "one");
        assert!(
            history.contains(&"pa".to_string()),
            "limit {limit}: A's saved password is gone: {history:?}"
        );
        assert!(
            history.len() <= limit as usize + 1,
            "limit {limit}: {history:?}"
        );
        assert!(summary.conflicts.is_empty(), "limit {limit}: {summary:?}");
        assert_eq!(summary.entries_updated, 1, "limit {limit}: {summary:?}");
        // the version that was filed is only in memory: the vault is not clean, so that a save
        // writes it (a clean vault is not saved on quit, and `pa` would be gone)
        assert!(
            a.is_dirty(),
            "limit {limit}: the filed version is in memory only, the vault must be saved"
        );
        at(SAVE_T + 3, || a.save().unwrap());
        let written = fs::read(&path).unwrap();
        assert!(
            history_passwords(&Vault::open(&path, &creds()).unwrap(), "one")
                .contains(&"pa".to_string()),
            "limit {limit}: the file the save wrote holds `pa`"
        );

        // exchange 2: the stale device, opened from that file, merges it: nothing; exchange 3: A
        // again: nothing. No write.
        let mut b = Vault::open(&path, &creds()).unwrap();
        assert!(at(SAVE_T + 4, || b.merge_from_file()).unwrap().is_none());
        assert!(!b.is_dirty(), "limit {limit}");
        assert!(at(SAVE_T + 4, || a.merge_from_file()).unwrap().is_none());
        assert!(!a.is_dirty(), "limit {limit}");
        assert_eq!(
            fs::read(&path).unwrap(),
            written,
            "limit {limit}: nothing was written"
        );

        // the next save writes what memory has, `pa` in the history; B merges that: still clean
        at(SAVE_T + 5, || set_password(&mut a, "two", "p1"));
        at(SAVE_T + 6, || a.save().unwrap());
        let disk = Vault::open(&path, &creds()).unwrap();
        assert!(
            history_passwords(&disk, "one").contains(&"pa".to_string()),
            "limit {limit}: the saved file has the unseen version"
        );
        // The limit applies to every version alike when the two histories meet in B: B may hold a
        // newer version that the file lacks (then it saves it, once) ...
        let summary = at(SAVE_T + 7, || b.merge_from_file()).unwrap().unwrap();
        assert!(summary.conflicts.is_empty(), "limit {limit}: {summary:?}");
        if b.is_dirty() {
            at(SAVE_T + 8, || b.save().unwrap());
        }
        // ... and A merges that, and saves if it must; from then on nobody writes: three
        // exchanges at most, then the files and the vaults are still
        let summary = at(SAVE_T + 9, || a.merge_from_file()).unwrap();
        assert!(
            summary.as_ref().is_none_or(|s| s.conflicts.is_empty()),
            "limit {limit}: {summary:?}"
        );
        if a.is_dirty() {
            at(SAVE_T + 10, || a.save().unwrap());
        }
        let written = fs::read(&path).unwrap();
        at(SAVE_T + 11, || b.merge_from_file()).unwrap();
        assert!(!b.is_dirty(), "limit {limit}");
        at(SAVE_T + 12, || a.merge_from_file()).unwrap();
        assert!(!a.is_dirty(), "limit {limit}");
        assert_eq!(
            fs::read(&path).unwrap(),
            written,
            "limit {limit}: no write ping-pong"
        );

        // the next ordinary edit of the entry applies the limit
        at(SAVE_T + 9, || set_notes(&mut a, "one", "after"));
        assert!(
            history_passwords(&a, "one").len() <= limit as usize,
            "limit {limit}: {:?}",
            history_passwords(&a, "one")
        );
    }
}

/// With a history limit of 0 the unseen version is not kept (there is no room for any version), and
/// a clean reload leaves nothing over the limit and nothing to save.
#[test]
fn a_stale_device_with_a_history_limit_of_zero_keeps_no_version() {
    let Pair {
        dir: _d,
        path,
        mut a,
        mut b,
    } = pair(|v| {
        limited_entry(0)(v);
        v.add_simple("two", "user", "p0");
    });
    at(2000, || set_password(&mut a, "one", "pa"));
    at(SAVE_T, || a.save().unwrap());
    at(3001, || set_notes(&mut b, "one", "nb"));
    let stale = at(3100, || b.to_bytes().unwrap());
    fs::write(&path, &stale).unwrap();
    let summary = at(SAVE_T + 2, || a.merge_from_file()).unwrap().unwrap();
    assert_eq!(history_passwords(&a, "one"), Vec::<String>::new());
    assert!(summary.conflicts.is_empty(), "{summary:?}");
    assert!(!a.is_dirty());
}

/// The same with no history limit that bites: the current password goes back to the stale device's
/// (the times decide, as in every KeePass merge) and no conflict is reported, since this vault had
/// not changed the entry since it saved. Accepted: the replaced version, `pa`, is in the history.
#[test]
fn a_stale_overwrite_reverts_a_password_with_no_conflict_and_files_the_replaced_one() {
    let Pair {
        dir: _d,
        path,
        mut a,
        mut b,
    } = pair(two_entries_for_a_stale_copy);
    at(2000, || set_password(&mut a, "one", "pa"));
    at(SAVE_T, || a.save().unwrap());
    at(3001, || set_notes(&mut b, "one", "nb"));
    let stale = at(3100, || b.to_bytes().unwrap());
    fs::write(&path, &stale).unwrap();
    let summary = at(SAVE_T + 2, || a.merge_from_file()).unwrap().unwrap();
    assert_eq!(
        password(&a, "one"),
        "p0",
        "the stale device's version is the entry"
    );
    assert!(
        history_passwords(&a, "one").contains(&"pa".to_string()),
        "{:?}",
        history_passwords(&a, "one")
    );
    assert!(summary.conflicts.is_empty(), "{summary:?}");
}

/// The loser is the file's version, which is the base's: A edits, the file only has a change of
/// another entry. No conflict, no version filed, A stays dirty and saves the right thing, and B
/// picks it up clean, with no conflict, with every history limit.
#[test]
fn the_unchanged_loser_in_the_file_is_no_conflict_and_nothing_is_filed() {
    for limit in [0u32, 1, 10] {
        let Pair {
            dir: _d,
            path,
            mut a,
            mut b,
        } = pair(|v| {
            limited_entry(limit)(v);
            v.add_simple("two", "user", "p0");
        });
        at(2000, || set_password(&mut a, "one", "pa"));
        at(2001, || set_password(&mut b, "two", "pb"));
        at(SAVE_T, || b.save().unwrap());
        let before = history_passwords(&a, "one");
        let summary = at(SAVE_T + 1, || a.merge_from_file()).unwrap().unwrap();
        assert!(summary.conflicts.is_empty(), "limit {limit}: {summary:?}");
        assert_eq!(history_passwords(&a, "one"), before, "limit {limit}");
        assert!(a.is_dirty(), "limit {limit}");
        at(SAVE_T + 2, || a.save().unwrap());
        let disk = Vault::open(&path, &creds()).unwrap();
        assert_eq!(password(&disk, "one"), "pa");
        assert_eq!(password(&disk, "two"), "pb");
        assert_eq!(history_passwords(&disk, "one"), before, "limit {limit}");
        let summary = at(SAVE_T + 3, || b.merge_from_file()).unwrap().unwrap();
        assert!(summary.conflicts.is_empty(), "limit {limit}: {summary:?}");
        assert!(!b.is_dirty(), "limit {limit}");
    }
}

// ---- 25. a version this vault filed reaches the file ------------------------------------------------

/// The stale-device scenario of the tests above: A saved `pa` for "one"; a stale device that never
/// saw it edited the notes of "one" `limit + 1` times, later, and its bytes replaced the file.
/// Returns the vault A after it has merged that file (nothing saved since).
fn a_after_the_stale_file(limit: u32) -> (Pair, Vec<u8>) {
    let mut p = pair(|v| {
        limited_entry(limit)(v);
        v.add_simple("two", "user", "p0");
    });
    at(2000, || set_password(&mut p.a, "one", "pa"));
    at(SAVE_T, || p.a.save().unwrap());
    for k in 0..=limit {
        at(3001 + 2 * i64::from(k), || {
            set_notes(&mut p.b, "one", &format!("nb{k}"))
        });
    }
    let stale = at(3100, || p.b.to_bytes().unwrap());
    fs::write(&p.path, &stale).unwrap();
    at(SAVE_T + 2, || p.a.merge_from_file()).unwrap().unwrap();
    (p, stale)
}

/// A reload that filed the vault's own version (the file never had it) leaves the vault DIRTY, so
/// that it is saved when the app quits: a clean vault is not saved, and the version, which was
/// only in memory, would be gone. Quitting after the save keeps it, for every limit.
#[test]
fn a_reload_that_filed_a_saved_password_leaves_the_vault_dirty_and_quitting_keeps_it() {
    for limit in [1u32, 2, 3] {
        let (
            Pair {
                dir: _d,
                path,
                mut a,
                ..
            },
            _,
        ) = a_after_the_stale_file(limit);
        assert!(a.is_dirty(), "limit {limit}");
        assert!(
            history_passwords(&a, "one").contains(&"pa".to_string()),
            "limit {limit}"
        );
        at(SAVE_T + 3, || a.save().unwrap()); // what the app does with a dirty vault on quit
        drop(a);
        let reopened = Vault::open(&path, &creds()).unwrap();
        assert!(
            history_passwords(&reopened, "one").contains(&"pa".to_string()),
            "limit {limit}: pa lost on quit: {:?}",
            history_passwords(&reopened, "one")
        );
        assert!(!reopened.is_dirty());
    }
}

/// The same with the default limits (10 versions, 6 MiB) and an entry with a 2.5 MB attachment (a
/// scanned document): the size limit leaves room for two versions, so three stale edits do it.
#[test]
fn default_limits_and_a_big_attachment_keep_a_saved_password_on_quit() {
    let Pair {
        dir: _d,
        path,
        mut a,
        b: mut stale,
    } = pair(|v| {
        v.add_simple("one", "user", "p0");
        let id = eid(v, "one");
        v.add_attachment(id, "scan.pdf", &blob(7, 2_500_000))
            .unwrap();
        v.add_simple("two", "user", "p0");
    });
    at(2000, || set_password(&mut a, "one", "pa"));
    at(SAVE_T, || a.save().unwrap());
    for k in 0..3 {
        at(3001 + 2 * k, || {
            set_notes(&mut stale, "one", &format!("nb{k}"))
        });
    }
    let bytes = at(3100, || stale.to_bytes().unwrap());
    fs::write(&path, &bytes).unwrap();
    at(SAVE_T + 2, || a.merge_from_file()).unwrap().unwrap();
    assert!(a.is_dirty(), "the version is in memory only");
    at(SAVE_T + 3, || a.save().unwrap());
    drop(a);
    let reopened = Vault::open(&path, &creds()).unwrap();
    assert!(
        history_passwords(&reopened, "one").contains(&"pa".to_string()),
        "pa lost on quit: {:?}",
        history_passwords(&reopened, "one")
    );
}

/// The protection lasted one merge, once: A reloads the stale file (`pa` filed and protected); the
/// stale writer saves once more (another entry) before A saves; A's save merges that file first,
/// and the version is still protected: the file A writes holds it.
#[test]
fn a_second_change_of_the_file_before_the_save_keeps_the_protected_loser() {
    for limit in [1u32, 2, 3] {
        let (
            Pair {
                dir: _d,
                path,
                mut a,
                b: mut stale,
            },
            _,
        ) = a_after_the_stale_file(limit);
        let after_reload = history_passwords(&a, "one");
        // the stale writer saves again (another entry)
        at(3200, || set_password(&mut stale, "two", "p1"));
        fs::write(&path, at(3201, || stale.to_bytes().unwrap())).unwrap();
        at(SAVE_T + 3, || set_password(&mut a, "two", "pz")); // the user edits and saves
        at(SAVE_T + 4, || a.save().unwrap());
        let disk = Vault::open(&path, &creds()).unwrap();
        let hist = history_passwords(&disk, "one");
        assert!(
            hist.contains(&"pa".to_string()),
            "limit {limit}: pa lost by the second merge: after the reload {after_reload:?}, file {hist:?}"
        );
    }
}

/// The same with a save that fails in between (the file cannot be replaced): the version stays
/// owed, and a later save that works writes it, through one more change of the file.
#[cfg(unix)]
#[test]
fn a_failed_save_keeps_the_version_owed_to_the_file() {
    use std::os::unix::fs::PermissionsExt;
    let limit = 2;
    let (
        Pair {
            dir,
            path,
            mut a,
            b: mut stale,
        },
        _,
    ) = a_after_the_stale_file(limit);
    at(SAVE_T + 3, || set_password(&mut a, "two", "pz"));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
    let failed = at(SAVE_T + 4, || a.save());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(failed.is_err(), "{failed:?}");
    assert!(a.is_dirty());
    // the file changes again, then the save works
    at(3300, || set_password(&mut stale, "two", "p2"));
    fs::write(&path, at(3301, || stale.to_bytes().unwrap())).unwrap();
    at(SAVE_T + 5, || a.save().unwrap());
    let disk = Vault::open(&path, &creds()).unwrap();
    assert!(
        history_passwords(&disk, "one").contains(&"pa".to_string()),
        "{:?}",
        history_passwords(&disk, "one")
    );
}

/// A writes the version once (limits 1, 2, 3, 10; three vaults on one file): after that one
/// extra write, nobody writes any more, and every vault is clean. (The stale device, which never
/// saved its own edits itself, writes them once: that is its own change, not the version.)
#[test]
fn a_filed_version_is_written_once_and_then_nobody_writes() {
    for limit in [1u32, 2, 3, 10] {
        let Pair {
            dir: _d,
            path,
            mut a,
            b: mut stale,
        } = pair(|v| {
            limited_entry(limit)(v);
            v.add_simple("two", "user", "p0");
        });
        let mut c = Vault::open(&path, &creds()).unwrap();
        at(2000, || set_password(&mut a, "one", "pa"));
        at(SAVE_T, || a.save().unwrap());
        at(SAVE_T + 1, || c.merge_from_file()).unwrap();
        for k in 0..=limit {
            at(3001 + 2 * i64::from(k), || {
                set_notes(&mut stale, "one", &format!("nb{k}"))
            });
        }
        let bytes = at(3100, || stale.to_bytes().unwrap());
        fs::write(&path, &bytes).unwrap();
        at(SAVE_T + 2, || a.merge_from_file()).unwrap().unwrap();
        assert!(a.is_dirty(), "limit {limit}: the extra write is due");
        at(SAVE_T + 3, || a.save().unwrap()); // the one extra write
        assert!(
            history_passwords(&Vault::open(&path, &creds()).unwrap(), "one")
                .contains(&"pa".to_string())
        );
        let mut writes = 0;
        for round in 0..4i64 {
            for (name, v) in [("c", &mut c), ("stale", &mut stale), ("a", &mut a)] {
                let _ = at(SAVE_T + 10 + round, || v.merge_from_file()).unwrap();
                if v.is_dirty() {
                    // (only the stale device, whose own edits were never saved by itself: its
                    // bytes were put in the file by hand, so it is dirty, once)
                    assert_eq!(
                        (name, round),
                        ("stale", 0),
                        "limit {limit}: an unexpected write"
                    );
                    writes += 1;
                    at(SAVE_T + 11 + round, || v.save().unwrap());
                }
            }
        }
        assert!(
            writes <= 1,
            "limit {limit}: {writes} writes after the extra one"
        );
        let settled = fs::read(&path).unwrap();
        for v in [&mut c, &mut stale, &mut a] {
            let _ = at(SAVE_T + 50, || v.merge_from_file()).unwrap();
            assert!(!v.is_dirty(), "limit {limit}");
        }
        assert_eq!(fs::read(&path).unwrap(), settled, "limit {limit}");
    }
}

/// Two vaults that both keep editing the same entry and saving, for 20 exchanges: the history
/// does not grow without bound (a protected version is written by the next save and the limit
/// applies again), and at the end nobody writes any more.
#[test]
fn owed_versions_do_not_grow_over_twenty_exchanges() {
    let limit = 3u32;
    let Pair {
        dir: _d,
        path,
        mut a,
        mut b,
    } = pair(|v| {
        limited_entry(limit)(v);
        v.add_simple("two", "user", "p0");
    });
    let mut longest = 0;
    for round in 0..20i64 {
        let t = 2000 + 100 * round;
        at(t, || set_password(&mut a, "one", &format!("a{round}")));
        // a stale edit of B: B did not merge since the last round, and edits at a later time
        at(t + 10, || set_password(&mut b, "one", &format!("b{round}")));
        at(t + 20, || set_notes(&mut b, "one", &format!("n{round}")));
        for (v, dt) in [(&mut a, 30), (&mut b, 40)] {
            at(t + dt, || {
                let _ = v.save();
            });
            longest = longest.max(history_passwords(v, "one").len());
        }
    }
    // settle: everyone merges and saves what is due, a few times
    for round in 0..6i64 {
        for v in [&mut a, &mut b] {
            let _ = at(SAVE_T + round, || v.merge_from_file());
            if v.is_dirty() {
                at(SAVE_T + round, || v.save().unwrap());
            }
            longest = longest.max(history_passwords(v, "one").len());
        }
    }
    assert!(
        longest <= limit as usize + 3,
        "the history grew to {longest} versions under a limit of {limit}"
    );
    let settled = fs::read(&path).unwrap();
    for v in [&mut a, &mut b] {
        let _ = at(SAVE_T + 90, || v.merge_from_file()).unwrap();
        assert!(!v.is_dirty());
    }
    assert_eq!(fs::read(&path).unwrap(), settled);
}

/// A changes the password to `pa`, then back to `p0` (the site refused `pa`), and saves. A stale
/// device changes p0 -> pb1 -> pb2 later. Limit 2. After A's reload, `p0` (A's saved current
/// password) is the old version that stands for it in the other history, and it is protected: it
/// is in the history, and in the file after the save.
#[test]
fn a_reverted_password_held_only_as_an_old_version_is_kept_by_the_union() {
    let Pair {
        dir: _d,
        path,
        mut a,
        b: mut stale,
    } = pair(|v| {
        limited_entry(2)(v);
        v.add_simple("two", "user", "p0");
    });
    at(2000, || set_password(&mut a, "one", "pa"));
    at(2002, || set_password(&mut a, "one", "p0"));
    at(SAVE_T, || a.save().unwrap());
    at(3001, || set_password(&mut stale, "one", "pb1"));
    at(3003, || set_password(&mut stale, "one", "pb2"));
    let bytes = at(3100, || stale.to_bytes().unwrap());
    fs::write(&path, &bytes).unwrap();
    at(SAVE_T + 2, || a.merge_from_file()).unwrap().unwrap();
    let cur = password(&a, "one");
    let hist = history_passwords(&a, "one");
    assert!(
        cur == "p0" || hist.contains(&"p0".to_string()),
        "A's saved current password p0 is neither current nor in the history: {cur:?} {hist:?}"
    );
    if a.is_dirty() {
        at(SAVE_T + 3, || a.save().unwrap());
    }
    let disk = Vault::open(&path, &creds()).unwrap();
    assert!(
        password(&disk, "one") == "p0"
            || history_passwords(&disk, "one").contains(&"p0".to_string()),
        "{:?}",
        history_passwords(&disk, "one")
    );
}

/// A device whose clock is 4.6 days ahead edited an entry that a device with a normal clock did
/// not touch. The normal one never believes the fast one's time, and keeps its own version, which
/// the file's history holds: it has nothing to write, so it does not write (and does not make the
/// fast device write back): no ping-pong for as long as the clock is off. The fast device's edit
/// is in the normal device's history (the conflict), the normal device's version is in the file's
/// history, and nothing is lost on either side. The warning about the time stays on every merge.
#[test]
fn a_device_with_a_fast_clock_and_a_normal_one_do_not_write_forever() {
    const FAST: i64 = 400_000;
    let Pair {
        dir: _d,
        path,
        mut a,
        mut b,
    } = pair(one_entry);
    at(FAST + 2001, || set_password(&mut b, "one", "pb"));
    at(FAST + 9000, || b.save().unwrap());
    let mut writes = Vec::new();
    for round in 0..6i64 {
        let sa = at(9001 + 10 * round, || a.merge_from_file()).unwrap();
        if let Some(sa) = &sa {
            assert_eq!(sa.implausible_times, 1, "round {round}: {sa:?}");
        }
        let a_dirty = a.is_dirty();
        if a_dirty {
            at(9002 + 10 * round, || a.save().unwrap());
        }
        at(FAST + 9001 + 10 * round, || b.merge_from_file()).unwrap();
        let b_dirty = b.is_dirty();
        if b_dirty {
            at(FAST + 9002 + 10 * round, || b.save().unwrap());
        }
        writes.push((a_dirty, b_dirty));
    }
    let after_first = writes[1..].iter().filter(|(a, b)| *a || *b).count();
    assert!(
        writes[1..].iter().all(|(a, _)| !a),
        "the normal device writes after the first exchange: {writes:?}"
    );
    assert_eq!(after_first, 0, "{writes:?}");
    // nothing is lost: the normal device has its own version and the fast device's in its history
    assert_eq!(password(&a, "one"), "p0");
    assert!(history_passwords(&a, "one").contains(&"pb".to_string()));
    // the normal device's version is in the file's history, and the file has the fast device's
    let disk = Vault::open(&path, &creds()).unwrap();
    assert_eq!(password(&disk, "one"), "pb");
    assert!(history_passwords(&disk, "one").contains(&"p0".to_string()));
    assert_eq!(password(&b, "one"), "pb");
}

/// The same when the normal device has edited the entry too (its version is not in the file's
/// history): it writes once (its version over the unbelieved one), the fast device writes its
/// own back once, and from the second exchange on nobody writes.
#[test]
fn a_fast_clock_and_a_normal_one_that_both_edited_write_a_bounded_number_of_times() {
    const FAST: i64 = 400_000;
    let Pair {
        dir: _d,
        path: _p,
        mut a,
        mut b,
    } = pair(one_entry);
    at(FAST + 2001, || set_password(&mut b, "one", "pb"));
    at(FAST + 9000, || b.save().unwrap());
    at(2500, || set_password(&mut a, "one", "pa"));
    let mut writes = Vec::new();
    for round in 0..6i64 {
        at(9001 + 10 * round, || a.merge_from_file()).unwrap();
        let a_dirty = a.is_dirty();
        if a_dirty {
            at(9002 + 10 * round, || a.save().unwrap());
        }
        at(FAST + 9001 + 10 * round, || b.merge_from_file()).unwrap();
        let b_dirty = b.is_dirty();
        if b_dirty {
            at(FAST + 9002 + 10 * round, || b.save().unwrap());
        }
        writes.push((a_dirty, b_dirty));
    }
    assert!(
        writes[2..].iter().all(|(a, b)| !a && !b),
        "writes: {writes:?}"
    );
    // nothing is lost on either side
    for (name, v) in [("a", &a), ("b", &b)] {
        let mut all = history_passwords(v, "one");
        all.push(password(v, "one"));
        for want in ["p0", "pa", "pb"] {
            assert!(
                all.contains(&want.to_string()),
                "{name} lost {want}: {all:?}"
            );
        }
    }
}

/// Documented, not fixed: an entry dated T_F, which was implausible when A edited it and is
/// plausible later, wins over A's edit once it is within a day (the version of a device that
/// never reloaded since is the newest by its time); A's edit is in the history, not lost.
#[test]
fn a_far_future_version_that_becomes_plausible_wins_and_the_edit_in_between_is_in_the_history() {
    const T_F: i64 = 200_000;
    let bytes = base_raw(|db| {
        let root = db.root().id();
        let mut g = db.group_mut(root).unwrap();
        {
            let mut e = g.add_entry();
            e.set_unprotected("Title", "far");
            e.set_protected("Password", "p0");
            e.times.last_modification = Some(time(T_F));
        }
        let mut e2 = g.add_entry();
        e2.set_unprotected("Title", "two");
        e2.set_protected("Password", "p0");
    });
    let Pair {
        dir: _d,
        path: _p,
        mut a,
        b: mut c,
    } = pair_from(&bytes);
    at(2000, || set_password(&mut a, "far", "pa"));
    at(9000, || a.save().unwrap());
    // days later T_F is within 24 h: C, which still holds the T_F version, edits another entry
    at(150_000, || set_password(&mut c, "two", "pc"));
    at(150_001, || c.save().unwrap());
    at(150_002, || a.merge_from_file()).unwrap().unwrap();
    assert_eq!(
        password(&a, "far"),
        "p0",
        "the T_F version is the newest now"
    );
    assert!(
        history_passwords(&a, "far").contains(&"pa".to_string()),
        "A's edit is in the history: {:?}",
        history_passwords(&a, "far")
    );
}

// ---- 26. the shell is told; two accepted limits, pinned --------------------------------------------

/// The summary and the vault say when a version is owed to the file: after the merge that filed
/// it, `owed_versions` is 1 and `has_versions_owed_to_the_file()` is true (the vault is dirty, and
/// a shell must save at once and not offer to discard); after the save that wrote it, both are
/// back to nothing. A merge that files nothing says 0.
#[test]
fn the_summary_and_the_vault_say_when_a_version_is_owed_to_the_file() {
    for limit in [1u32, 2, 3] {
        let (
            Pair {
                dir: _d,
                path: _p,
                mut a,
                ..
            },
            _,
        ) = a_after_the_stale_file(limit);
        let summary = a.last_merge().cloned().unwrap();
        assert_eq!(summary.owed_versions, 1, "limit {limit}: {summary:?}");
        assert!(!summary.is_empty());
        assert!(a.has_versions_owed_to_the_file(), "limit {limit}");
        assert!(a.is_dirty());
        assert!(format!("{summary:?}").contains("owed_versions: 1"));
        at(SAVE_T + 3, || a.save().unwrap());
        assert!(!a.has_versions_owed_to_the_file(), "limit {limit}");
        assert!(!a.is_dirty());
    }
    // a merge that files nothing: another program only added an entry
    let Pair {
        dir: _d,
        path,
        mut a,
        b: mut other,
    } = pair(one_entry);
    at(2000, || other.add_simple("new", "u", "p"));
    at(SAVE_T, || other.save().unwrap());
    let summary = at(SAVE_T + 1, || a.merge_from_file()).unwrap().unwrap();
    assert_eq!(summary.owed_versions, 0, "{summary:?}");
    assert!(!a.has_versions_owed_to_the_file());
    assert!(!a.is_dirty());
    let _ = path;
}

/// An ordinary edit that trims the owed version ends the debt: the version is not in the history
/// any more, so nothing is owed, and the question says no.
#[test]
fn an_edit_that_trims_the_owed_version_ends_the_debt() {
    let (
        Pair {
            dir: _d,
            path: _p,
            mut a,
            ..
        },
        _,
    ) = a_after_the_stale_file(1);
    assert!(a.has_versions_owed_to_the_file());
    // limit 1: the next ordinary edit of the entry keeps one version, the one it files
    at(SAVE_T + 3, || set_password(&mut a, "one", "pn"));
    assert!(
        !history_passwords(&a, "one").contains(&"pa".to_string()),
        "{:?}",
        history_passwords(&a, "one")
    );
    assert!(!a.has_versions_owed_to_the_file());
}

/// Accepted, pinned (a): three devices, one with a clock more than a day ahead. A and the fast
/// device B edit the password (B's edit is dated 4.6 days ahead and saved); a third device C with
/// a normal clock that last read the older base keeps the older version as the entry against the
/// version it does not believe: the believable newer edit (A's) is in the history of the file,
/// not the entry, and C writes the older version back with its next save, with the newer ones in
/// its history.
#[test]
fn a_third_device_with_a_normal_clock_keeps_the_older_version_against_the_unbelieved_one() {
    const FAST: i64 = 400_000;
    let Pair {
        dir: _d,
        path,
        mut a,
        mut b,
    } = pair(two_entries_for_a_stale_copy);
    let mut c = Vault::open(&path, &creds()).unwrap();
    at(2000, || set_password(&mut a, "one", "pa"));
    at(SAVE_T, || a.save().unwrap());
    // B reads A's file, then edits with its fast clock
    at(FAST + 1, || b.merge_from_file()).unwrap();
    at(FAST + 2001, || set_password(&mut b, "one", "pb"));
    at(FAST + 9000, || b.save().unwrap());
    // C, which last read the base, merges: the file's current version is not believed
    let summary = at(9100, || c.merge_from_file()).unwrap().unwrap();
    assert!(summary.implausible_times >= 1, "{summary:?}");
    assert_eq!(
        password(&c, "one"),
        "p0",
        "the older version stays the entry"
    );
    let history = history_passwords(&c, "one");
    assert!(history.contains(&"pa".to_string()), "{history:?}");
    assert!(history.contains(&"pb".to_string()), "{history:?}");
    // its next save (of something else) writes the older version back as the entry
    at(9200, || set_password(&mut c, "two", "pc"));
    at(9201, || c.save().unwrap());
    let disk = Vault::open(&path, &creds()).unwrap();
    assert_eq!(password(&disk, "one"), "p0");
    let history = history_passwords(&disk, "one");
    assert!(history.contains(&"pa".to_string()), "{history:?}");
    assert!(history.contains(&"pb".to_string()), "{history:?}");
}

/// Accepted, pinned (b): a version that was owed and written is in the file once. A later writer
/// whose own history fills the limit (a stale device with `limit` later edits of the entry) trims
/// it like any version: the file it writes does not hold `pa` any more, and the stale device's
/// edit is the entry.
#[test]
fn a_written_owed_version_is_trimmed_by_a_later_writer_whose_history_fills_the_limit() {
    let limit = 2u32;
    let mut p = pair(|v| {
        limited_entry(limit)(v);
        v.add_simple("two", "user", "p0");
    });
    let mut late = Vault::open(&p.path, &creds()).unwrap(); // another stale device
    at(2000, || set_password(&mut p.a, "one", "pa"));
    at(SAVE_T, || p.a.save().unwrap());
    for k in 0..=limit {
        at(3001 + 2 * i64::from(k), || {
            set_notes(&mut p.b, "one", &format!("nb{k}"))
        });
    }
    fs::write(&p.path, at(3100, || p.b.to_bytes().unwrap())).unwrap();
    at(SAVE_T + 2, || p.a.merge_from_file()).unwrap().unwrap();
    at(SAVE_T + 3, || p.a.save().unwrap()); // the owed version is written
    assert!(
        history_passwords(&Vault::open(&p.path, &creds()).unwrap(), "one")
            .contains(&"pa".to_string())
    );
    // the later writer: `limit` edits of the entry, later than everything, then a merging save
    for k in 0..limit {
        at(5001 + 2 * i64::from(k), || {
            set_notes(&mut late, "one", &format!("late{k}"))
        });
    }
    at(SAVE_T + 10, || late.save().unwrap());
    let disk = Vault::open(&p.path, &creds()).unwrap();
    assert_eq!(
        current(&disk, eid(&disk, "one")).notes,
        format!("late{}", limit - 1)
    );
    assert!(
        !history_passwords(&disk, "one").contains(&"pa".to_string()),
        "the limit trims it like any version: {:?}",
        history_passwords(&disk, "one")
    );
}
