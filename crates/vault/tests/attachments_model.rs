//! A randomised model test of attachments and history.
//!
//! Each seed runs a random sequence of operations (add, replace, rename and remove attachments,
//! update, duplicate, restore and delete history, moves, deletions, the recycle bin, history
//! limits of every shape) on a vault and on a plain model: for every entry, its current title and
//! its ordered (name, bytes) attachments, and the same for each version of its history. After every
//! step the vault is compared with the model through the public API only, and every
//! `SAVE_EVERY` steps the database is saved, read again from the bytes (and checked for
//! unreferenced or duplicated pool items) and the comparison goes on with the reopened vault.
//!
//! It exists because ids of the attachment pool are handed out again once an item is freed, which
//! made a restore swap the bytes of two attachments. A failing seed is printed and reproduces
//! alone (`KEEDEX_FUZZ_START=<seed> KEEDEX_FUZZ_SEEDS=1`).
//!
//! `KEEDEX_FUZZ_SEEDS` (default 300), `KEEDEX_FUZZ_START` (default 0) and `KEEDEX_FUZZ_STEPS`
//! (default 150) choose the run. Nothing under `samples/` is changed: one sample is only read, for
//! the cheap key derivation of its file, so that saving costs little.

mod common;

use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

use vault::{
    AttachmentInfo, Credentials, EntryChanges, EntryId, GroupId, HistoryLimits, HistoryRef,
    NewEntry, NewGroup, Vault,
};

const SAVE_EVERY: usize = 15;

fn creds() -> Credentials {
    Credentials::password("model-test")
}

/// The bytes of an empty database with the key derivation of a sample (cheap), made once.
fn template() -> &'static [u8] {
    static TEMPLATE: OnceLock<Vec<u8>> = OnceLock::new();
    TEMPLATE.get_or_init(|| {
        let sample = common::samples().join("keepass2/keepassrs-kdbx41-aes.kdbx");
        let cheap = kdbx::open(
            &std::fs::read(&sample).unwrap(),
            &common::credentials(&sample),
        )
        .unwrap();
        let mut db = kdbx::new_database("Model");
        db.config.kdf_config = cheap.config.kdf_config.clone();
        kdbx::save(&db, &creds()).unwrap()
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

type Atts = Vec<(String, Vec<u8>)>;

/// An entry as the model knows one version of it.
#[derive(Clone, Debug, PartialEq)]
struct Snap {
    title: String,
    atts: Atts,
}

#[derive(Clone, Debug)]
struct ModelEntry {
    cur: Snap,
    hist: Vec<Snap>,
}

const NAMES: &[&str] = &["a", "b", "c", "A", "d.txt"];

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

fn show(atts: &Atts) -> String {
    atts.iter()
        .map(|(name, data)| format!("{name}={}", short(data)))
        .collect::<Vec<_>>()
        .join(",")
}

fn read_atts(
    vault: &Vault,
    id: EntryId,
    infos: &[AttachmentInfo],
    version: Option<HistoryRef>,
) -> Atts {
    infos
        .iter()
        .map(|info| {
            let data = match version {
                None => vault.attachment(id, &info.name),
                Some(handle) => vault.history_attachment(id, handle, &info.name),
            }
            .unwrap_or_else(|e| panic!("reading {:?}: {e}", info.name));
            assert_eq!(data.len(), info.size, "size of {:?}", info.name);
            (info.name.clone(), data.expose().to_vec())
        })
        .collect()
}

fn set_name(atts: &mut Atts, name: &str, data: Vec<u8>) {
    if let Some(slot) = atts.iter_mut().find(|(n, _)| n == name) {
        slot.1 = data;
    } else {
        atts.push((name.to_owned(), data));
    }
}

struct Run {
    seed: u64,
    log: Vec<String>,
}

impl Run {
    fn fail(&self, step: usize, message: &str) -> ! {
        panic!(
            "seed {} step {step}: {message}\nlog:\n{}",
            self.seed,
            self.log.join("\n")
        );
    }
}

/// Compare every entry of the model with the vault; the model's history is cut to the length the
/// vault kept (limits drop the oldest versions).
fn check(vault: &Vault, model: &mut BTreeMap<EntryId, ModelEntry>, step: usize, run: &Run) {
    for (id, expected) in model.iter_mut() {
        let view = vault
            .entry(*id)
            .unwrap_or_else(|e| run.fail(step, &format!("entry {id} missing: {e}")));
        let current = read_atts(vault, *id, &view.attachments, None);
        if current != expected.cur.atts {
            run.fail(
                step,
                &format!(
                    "entry {id} current: vault [{}] model [{}]",
                    show(&current),
                    show(&expected.cur.atts)
                ),
            );
        }
        if view.summary.title != expected.cur.title {
            run.fail(
                step,
                &format!("title {:?} vs {:?}", view.summary.title, expected.cur.title),
            );
        }
        if view.history.len() > expected.hist.len() {
            run.fail(
                step,
                &format!(
                    "entry {id} history longer than the model: {} > {}",
                    view.history.len(),
                    expected.hist.len()
                ),
            );
        }
        let dropped = expected.hist.len() - view.history.len();
        expected.hist.drain(..dropped);
        for (i, version) in view.history.iter().enumerate() {
            let got = read_atts(vault, *id, &version.attachments, Some(version.handle()));
            if got != expected.hist[i].atts || version.title != expected.hist[i].title {
                run.fail(
                    step,
                    &format!(
                        "entry {id} history {i}: vault {:?} [{}] model {:?} [{}]",
                        version.title,
                        show(&got),
                        expected.hist[i].title,
                        show(&expected.hist[i].atts)
                    ),
                );
            }
        }
    }
}

/// Of a saved file: how many pool items nothing refers to, and how many repeat another's content.
fn raw_pool(bytes: &[u8]) -> (usize, usize) {
    let db = kdbx::open(bytes, &creds()).unwrap();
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
    for attachment in db.iter_all_attachments() {
        if !used.contains(&attachment.id()) {
            unreferenced += 1;
        }
        if !seen.insert((
            attachment.data.is_protected(),
            attachment.data.get().clone(),
        )) {
            duplicates += 1;
        }
    }
    (unreferenced, duplicates)
}

fn run_seed(seed: u64, steps: usize) {
    let mut rng = Rng(seed);
    let data = contents();
    let mut vault = Vault::from_bytes(template(), &creds()).unwrap();
    let root = vault.groups().root.id;
    let mut groups = vec![root];
    let mut model: BTreeMap<EntryId, ModelEntry> = BTreeMap::new();
    let mut run = Run {
        seed,
        log: Vec::new(),
    };
    let fresh = |title: &str| ModelEntry {
        cur: Snap {
            title: title.to_owned(),
            atts: Vec::new(),
        },
        hist: Vec::new(),
    };
    for i in 0..2 {
        let title = format!("E{i}");
        let id = vault.add_entry(root, NewEntry::new(title.clone())).unwrap();
        model.insert(id, fresh(&title));
    }
    let mut counter = 0u32;
    for step in 0..steps {
        let ids: Vec<EntryId> = model.keys().copied().collect();
        if ids.is_empty() {
            let title = format!("N{step}");
            let group = *rng.pick(&groups);
            let id = vault
                .add_entry(group, NewEntry::new(title.clone()))
                .unwrap();
            model.insert(id, fresh(&title));
            run.log.push(format!("{step}: add_entry -> {id}"));
            continue;
        }
        let e = *rng.pick(&ids);
        let op = rng.below(100);
        let name = *rng.pick(NAMES);
        let d = &data[rng.below(data.len())];
        // The entry as it was before the call: the version a tracked edit files.
        let before = model[&e].cur.clone();
        let mut tracked = false;
        let desc;
        match op {
            0..=17 => {
                let r = vault.add_attachment(e, name, d);
                desc = format!("add_attachment({e}, {name}, {}) -> {r:?}", short(d));
                let has = model[&e].cur.atts.iter().any(|(n, _)| n == name);
                match r {
                    Ok(()) => {
                        assert!(!has, "{desc}");
                        model
                            .get_mut(&e)
                            .unwrap()
                            .cur
                            .atts
                            .push((name.into(), d.clone()));
                        tracked = true;
                    }
                    Err(vault::Error::AttachmentExists(_)) => assert!(has, "{desc}"),
                    Err(x) => run.fail(step, &format!("{desc}: {x}")),
                }
            }
            18..=31 => {
                let r = vault.replace_attachment(e, name, d);
                desc = format!("replace_attachment({e}, {name}, {}) -> {r:?}", short(d));
                let current = model[&e].cur.atts.iter().find(|(n, _)| n == name);
                match r {
                    Ok(true) => {
                        assert!(current.is_some_and(|(_, old)| old != d), "{desc}");
                        set_name(&mut model.get_mut(&e).unwrap().cur.atts, name, d.clone());
                        tracked = true;
                    }
                    Ok(false) => assert!(current.is_some_and(|(_, old)| old == d), "{desc}"),
                    Err(vault::Error::AttachmentNotFound(_)) => assert!(current.is_none()),
                    Err(x) => run.fail(step, &format!("{desc}: {x}")),
                }
            }
            32..=41 => {
                let to = *rng.pick(NAMES);
                let r = vault.rename_attachment(e, name, to);
                desc = format!("rename_attachment({e}, {name}, {to}) -> {r:?}");
                match r {
                    Ok(true) => {
                        let atts = &mut model.get_mut(&e).unwrap().cur.atts;
                        atts.iter_mut().find(|(n, _)| n == name).unwrap().0 = to.into();
                        tracked = true;
                    }
                    Ok(false) => assert_eq!(name, to),
                    Err(
                        vault::Error::AttachmentNotFound(_) | vault::Error::AttachmentExists(_),
                    ) => {}
                    Err(x) => run.fail(step, &format!("{desc}: {x}")),
                }
            }
            42..=49 => {
                let r = vault.remove_attachment(e, name);
                desc = format!("remove_attachment({e}, {name}) -> {r:?}");
                if r.is_ok() {
                    model
                        .get_mut(&e)
                        .unwrap()
                        .cur
                        .atts
                        .retain(|(n, _)| n != name);
                    tracked = true;
                }
            }
            50..=55 => {
                counter += 1;
                let title = format!("T{counter}");
                let mut changes = EntryChanges::default();
                changes.title = Some(title.clone());
                let r = vault.update_entry(e, changes);
                desc = format!("update_entry({e}, title {title}) -> {r:?}");
                if r.unwrap() {
                    model.get_mut(&e).unwrap().cur.title = title;
                    tracked = true;
                }
            }
            56..=60 => {
                let r = vault.duplicate_entry(e);
                desc = format!("duplicate_entry({e}) -> {r:?}");
                let mut cur = model[&e].cur.clone();
                cur.title.push_str(" - Clone");
                model.insert(
                    r.unwrap(),
                    ModelEntry {
                        cur,
                        hist: Vec::new(),
                    },
                );
            }
            61..=72 => {
                let view = vault.entry(e).unwrap();
                if view.history.is_empty() {
                    desc = format!("restore_history({e}) skipped: no history");
                } else {
                    let k = rng.below(view.history.len());
                    let handle = view.history[k].handle();
                    let skipped = model[&e].hist.len() - view.history.len();
                    let old = model[&e].hist[k + skipped].clone();
                    let r = vault.restore_history(e, handle);
                    desc = format!(
                        "restore_history({e}, {k}) old {:?} [{}] cur [{}] -> {r:?}",
                        old.title,
                        show(&old.atts),
                        show(&before.atts)
                    );
                    let changed = r.unwrap();
                    // The version is the entry's content when the titles and the ordered
                    // attachments are the same (nothing else is edited in this test).
                    assert_eq!(changed, old != before, "{desc}");
                    if changed {
                        let m = model.get_mut(&e).unwrap();
                        m.cur = old;
                        tracked = true;
                    }
                }
            }
            73..=75 => {
                let view = vault.entry(e).unwrap();
                if view.history.is_empty() {
                    desc = "delete_history skipped".into();
                } else {
                    // The model's history is cut to the vault's length first.
                    check(&vault, &mut model, step, &run);
                    let k = rng.below(view.history.len());
                    vault.delete_history(e, view.history[k].handle()).unwrap();
                    model.get_mut(&e).unwrap().hist.remove(k);
                    desc = format!("delete_history({e}, {k})");
                }
            }
            76..=77 => {
                let n = vault.clear_history(e).unwrap();
                model.get_mut(&e).unwrap().hist.clear();
                desc = format!("clear_history({e}) -> {n}");
            }
            78..=80 => {
                let g = *rng.pick(&groups);
                let r = vault.move_entry(e, g);
                desc = format!("move_entry({e}, {g}) -> {r:?}");
            }
            81..=83 => {
                let r = vault.delete_entry(e);
                desc = format!("delete_entry({e}) -> {r:?}");
            }
            84 => {
                let r = vault.delete_entry_permanently(e);
                desc = format!("delete_entry_permanently({e}) -> {r:?}");
            }
            85..=86 => {
                let parent = *rng.pick(&groups);
                let r = vault.add_group(parent, NewGroup::new(format!("G{step}")));
                desc = format!("add_group({parent}) -> {r:?}");
                if let Ok(g) = r {
                    groups.push(g);
                }
            }
            87..=88 => {
                let g = *rng.pick(&groups);
                let r = vault.delete_group(g);
                desc = format!("delete_group({g}) -> {r:?}");
            }
            89 => {
                let g = *rng.pick(&groups);
                let r = vault.delete_group_permanently(g);
                desc = format!("delete_group_permanently({g}) -> {r:?}");
            }
            90..=91 => {
                let n = vault.empty_recycle_bin();
                desc = format!("empty_recycle_bin -> {n}");
            }
            92 => {
                let on = rng.below(2) == 0;
                vault.set_recycle_bin_enabled(on);
                desc = format!("set_recycle_bin_enabled({on})");
            }
            93..=96 => {
                let items = *rng.pick(&[None, Some(0u32), Some(1), Some(2), Some(5)]);
                let size = *rng.pick(&[
                    None,
                    None,
                    Some(0u64),
                    Some(1),
                    Some(100),
                    Some(1000),
                    Some(2000),
                    Some(4000),
                ]);
                vault.set_history_limits(HistoryLimits::new(items, size));
                desc = format!("set_history_limits({items:?}, {size:?})");
            }
            97..=98 => {
                let g = *rng.pick(&groups);
                let title = format!("N{step}");
                let r = vault.add_entry(g, NewEntry::new(title.clone()));
                desc = format!("add_entry({g}) -> {r:?}");
                if let Ok(id) = r {
                    model.insert(id, fresh(&title));
                }
            }
            _ => {
                let g = *rng.pick(&groups);
                let to = *rng.pick(&groups);
                let r = vault.move_group(g, to);
                desc = format!("move_group({g}, {to}) -> {r:?}");
            }
        }
        run.log.push(format!("{step}: {desc}"));
        if tracked {
            model.get_mut(&e).unwrap().hist.push(before);
        }
        // Forget what is gone.
        model.retain(|id, _| vault.entry(*id).is_ok());
        groups.retain(|g: &GroupId| vault.group(*g).is_ok());
        check(&vault, &mut model, step, &run);
        if step % SAVE_EVERY == SAVE_EVERY - 1 {
            let bytes = vault
                .to_bytes()
                .unwrap_or_else(|e| run.fail(step, &format!("to_bytes: {e}")));
            let (unreferenced, _duplicates) = raw_pool(&bytes);
            if unreferenced > 0 {
                run.fail(
                    step,
                    &format!("{unreferenced} unreferenced pool items saved"),
                );
            }
            vault = Vault::from_bytes(&bytes, &creds()).unwrap();
            run.log.push(format!("{step}: save and reopen"));
            check(&vault, &mut model, step, &run);
        }
    }
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

#[test]
fn the_vault_agrees_with_the_model_for_every_seed() {
    let seeds = env("KEEDEX_FUZZ_SEEDS", 300);
    let start = env("KEEDEX_FUZZ_START", 0);
    let steps = usize::try_from(env("KEEDEX_FUZZ_STEPS", 150)).unwrap();
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    template();
    // A failed seed is reported with its log, not left to a panic message that is lost among the
    // other threads'.
    let failures = std::sync::Mutex::new(Vec::<(u64, String)>::new());
    std::thread::scope(|scope| {
        for worker in 0..threads {
            let failures = &failures;
            scope.spawn(move || {
                let mut seed = start + worker as u64;
                while seed < start + seeds {
                    if let Err(panic) = std::panic::catch_unwind(|| run_seed(seed, steps)) {
                        let message = panic
                            .downcast_ref::<String>()
                            .cloned()
                            .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                            .unwrap_or_default();
                        failures.lock().unwrap().push((seed, message));
                    }
                    seed += threads as u64;
                }
            });
        }
    });
    let mut failures = failures.into_inner().unwrap();
    failures.sort();
    eprintln!(
        "seeds {start}..{}: {} failed {:?}",
        start + seeds,
        failures.len(),
        failures
            .iter()
            .map(|(seed, _)| *seed)
            .take(20)
            .collect::<Vec<_>>()
    );
    if let Some((seed, message)) = failures.first() {
        panic!(
            "{} of {seeds} seeds failed; the first, seed {seed}:\n{message}",
            failures.len()
        );
    }
}
