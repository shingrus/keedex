//! The databases opened before, kept in a small settings file in the platform's config folder.
//!
//! The file holds only a path, a time and (on macOS) a bookmark of the database per line (see
//! `bookmark.rs`), nothing secret: no password, no key file
//! content, no key file path. It is written with mode 0600 (owner only) on Unix, replaced
//! atomically (written beside, then renamed), and a damaged or missing file is simply an empty
//! list: the app starts on the first-run screen instead of failing.
//!
//! Care taken with the file, because it lives in a folder other programs of the same user can
//! write to:
//!
//! - The temporary file beside it has a random name and is created with `create_new` (so an
//!   existing file or symbolic link of that name is an error, never written through) and
//!   `O_NOFOLLOW` on Unix.
//! - It is read as bytes and parsed line by line: a line that is not valid UTF-8, or not
//!   `time<TAB>path` with an optional `<TAB>base64 bookmark`, is skipped and the others are
//!   kept. Paths that are not valid UTF-8 are not remembered at all (a lossy conversion would
//!   remember a different path).
//! - Before saving, the file on disk is read again and merged with the list in memory, the
//!   newest time per path winning: another running instance may have written it meanwhile.
//! - Without a config folder (no home directory) nothing is read or written: the list lives in
//!   memory for this run only. There is no fallback to a shared temporary folder.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

/// How many databases are remembered.
pub const MAX_RECENT: usize = 10;

const FILE_NAME: &str = "recent.txt";

/// The most that is read of the file: ten lines, with their bookmarks, are far below this.
const MAX_FILE: u64 = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recent {
    pub path: PathBuf,
    /// Unix seconds of the last time it was opened.
    pub last_opened: i64,
    /// What lets the sandboxed Mac app open it again after a restart.
    pub bookmark: Option<Vec<u8>>,
}

/// The remembered databases, most recent first, and where they are kept (nowhere, for a list
/// that lives in memory only).
#[derive(Debug, Clone)]
pub struct Recents {
    dir: Option<PathBuf>,
    items: Vec<Recent>,
}

/// The folder for the app's settings: `Keedex` in the platform's config folder. A build with the
/// `selftest` feature also honours `$KEEDEX_DESKTOP_CONFIG_DIR`, so that a scripted run never
/// touches the user's real settings; a normal build has no such override (anything that could
/// set an environment variable of the app could point it at a folder of its choosing).
pub fn config_dir() -> Option<PathBuf> {
    #[cfg(feature = "selftest")]
    if let Some(dir) = std::env::var_os("KEEDEX_DESKTOP_CONFIG_DIR").filter(|dir| !dir.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    dirs::config_dir().map(|dir| dir.join(vault::OWN_FOLDER_NAME))
}

impl Recents {
    /// A list that is never read from or written to a file.
    pub fn in_memory() -> Self {
        Self {
            dir: None,
            items: Vec::new(),
        }
    }

    pub fn load(dir: PathBuf) -> Self {
        let items = read_items(&dir);
        Self {
            dir: Some(dir),
            items,
        }
    }

    /// Take over what was read from the settings file: its folder, and its list merged with what
    /// this one has noted meanwhile (the newest time per path).
    pub fn absorb(&mut self, loaded: Recents) {
        self.dir = loaded.dir;
        self.items = merge(std::mem::take(&mut self.items), loaded.items);
    }

    pub fn items(&self) -> &[Recent] {
        &self.items
    }

    pub fn most_recent(&self) -> Option<&Recent> {
        self.items.first()
    }

    /// Note that `path` was opened at `now`: it moves to the front. Paths that cannot be written
    /// on one line, or are not valid UTF-8, are not remembered.
    pub fn touch(&mut self, path: &Path, now: i64) {
        let Some(text) = path.to_str() else {
            return;
        };
        if text.contains(['\n', '\r', '\t']) || text.is_empty() {
            return;
        }
        self.items.retain(|item| item.path != path);
        self.items.insert(
            0,
            Recent {
                path: path.to_path_buf(),
                last_opened: now,
                bookmark: None,
            },
        );
        self.items.truncate(MAX_RECENT);
    }

    pub fn set_bookmark(&mut self, path: &Path, bookmark: Option<Vec<u8>>) {
        if let Some(item) = self.items.iter_mut().find(|item| item.path == path) {
            item.bookmark = bookmark;
        }
    }

    /// Write the list. What is on disk is read first and merged in (the newest time per path),
    /// so a second running instance's additions are not lost; the merged list is what this one
    /// holds afterwards.
    pub fn save(&mut self) -> std::io::Result<()> {
        let Some(dir) = self.dir.clone() else {
            return Ok(());
        };
        create_private_dir(&dir)?;
        let on_disk = read_items(&dir);
        self.items = merge(std::mem::take(&mut self.items), on_disk);
        let target = dir.join(FILE_NAME);
        let (temp, mut file) = create_temp(&dir, FILE_NAME)?;
        let written = file
            .write_all(render(&self.items).as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        written
            .and_then(|()| std::fs::rename(&temp, &target))
            .inspect_err(|_| {
                let _ = std::fs::remove_file(&temp);
            })
    }
}

/// Two lists into one: the newest time per path, newest first, at most [`MAX_RECENT`].
fn merge(ours: Vec<Recent>, theirs: Vec<Recent>) -> Vec<Recent> {
    let mut all: Vec<Recent> = Vec::new();
    for item in ours.into_iter().chain(theirs) {
        match all.iter_mut().find(|known| known.path == item.path) {
            Some(known) => {
                // The newer one's bookmark, or whichever there is.
                let newer = item.last_opened > known.last_opened;
                if item.bookmark.is_some() && (newer || known.bookmark.is_none()) {
                    known.bookmark = item.bookmark;
                }
                known.last_opened = known.last_opened.max(item.last_opened);
            }
            None => all.push(item),
        }
    }
    // Stable: on equal times the entries of `ours` stay in front.
    all.sort_by_key(|item| std::cmp::Reverse(item.last_opened));
    all.truncate(MAX_RECENT);
    all
}

fn read_items(dir: &Path) -> Vec<Recent> {
    let Ok(file) = std::fs::File::open(dir.join(FILE_NAME)) else {
        return Vec::new();
    };
    let mut bytes = Vec::new();
    if file.take(MAX_FILE).read_to_end(&mut bytes).is_err() {
        return Vec::new();
    }
    parse(&bytes)
}

fn render(items: &[Recent]) -> String {
    let mut out = String::new();
    for item in items {
        out.push_str(&format!("{}\t{}", item.last_opened, item.path.display()));
        if let Some(bookmark) = &item.bookmark {
            out.push('\t');
            out.push_str(&BASE64.encode(bookmark));
        }
        out.push('\n');
    }
    out
}

/// Line by line: a bad line is skipped, the rest is kept.
fn parse(bytes: &[u8]) -> Vec<Recent> {
    let mut items: Vec<Recent> = Vec::new();
    for line in bytes.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(tab) = line.iter().position(|b| *b == b'\t') else {
            continue;
        };
        let (time, rest) = (&line[..tab], &line[tab + 1..]);
        let mut fields = rest.splitn(2, |b| *b == b'\t');
        let path = fields.next().unwrap_or_default();
        // A damaged bookmark costs the bookmark, not the line.
        let bookmark = fields.next().and_then(|text| BASE64.decode(text).ok());
        let (Ok(time), Ok(path)) = (std::str::from_utf8(time), std::str::from_utf8(path)) else {
            continue;
        };
        let (Ok(last_opened), false) = (time.parse::<i64>(), path.is_empty()) else {
            continue;
        };
        let path = PathBuf::from(path);
        match items.iter_mut().find(|item| item.path == path) {
            Some(known) => known.last_opened = known.last_opened.max(last_opened),
            None => items.push(Recent {
                path,
                last_opened,
                bookmark,
            }),
        }
    }
    items.sort_by_key(|item| std::cmp::Reverse(item.last_opened));
    items.truncate(MAX_RECENT);
    items
}

#[cfg(unix)]
pub(crate) fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
pub(crate) fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// A new, empty temporary file beside the settings file: random name, never an existing file or
/// link (`create_new`), never through a link (`O_NOFOLLOW`), owner-only on Unix.
pub(crate) fn create_temp(
    dir: &Path,
    file_name: &str,
) -> std::io::Result<(PathBuf, std::fs::File)> {
    let mut last_error = None;
    for _ in 0..8 {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|e| std::io::Error::other(e.to_string()))?;
        let name: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let path = dir.join(format!("{file_name}.{name}.tmp"));
        match open_new_private(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                last_error = Some(error);
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_error.unwrap_or_else(|| std::io::Error::other("no temporary file name")))
}

#[cfg(unix)]
fn open_new_private(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(not(unix))]
fn open_new_private(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("keedex-recent-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn a_missing_file_is_an_empty_list() {
        let dir = scratch("missing");
        assert!(Recents::load(dir).items().is_empty());
    }

    #[test]
    fn the_newest_comes_first_and_a_repeat_moves_up() {
        let mut recents = Recents::load(scratch("order"));
        recents.touch(Path::new("/a/one.kdbx"), 100);
        recents.touch(Path::new("/a/two.kdbx"), 200);
        recents.touch(Path::new("/a/one.kdbx"), 300);
        let paths: Vec<_> = recents.items().iter().map(|r| r.path.clone()).collect();
        assert_eq!(
            paths,
            [PathBuf::from("/a/one.kdbx"), PathBuf::from("/a/two.kdbx")]
        );
        assert_eq!(recents.most_recent().unwrap().last_opened, 300);
    }

    #[test]
    fn only_ten_are_kept() {
        let mut recents = Recents::load(scratch("cap"));
        for i in 0..15 {
            recents.touch(Path::new(&format!("/a/{i}.kdbx")), i);
        }
        assert_eq!(recents.items().len(), MAX_RECENT);
        assert_eq!(recents.items()[0].path, PathBuf::from("/a/14.kdbx"));
    }

    #[test]
    fn saved_and_loaded_it_is_the_same_and_the_file_is_private() {
        let dir = scratch("roundtrip");
        let mut recents = Recents::load(dir.clone());
        recents.touch(Path::new("/a/one.kdbx"), 100);
        recents.touch(Path::new("/with space/two.kdbx"), 200);
        recents.save().unwrap();
        let again = Recents::load(dir.clone());
        assert_eq!(again.items(), recents.items());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&dir.join(FILE_NAME)), 0o600);
            assert_eq!(mode(&dir), 0o700);
        }
        // Nothing but paths and times is in the file, and no temporary file is left.
        let text = std::fs::read_to_string(dir.join(FILE_NAME)).unwrap();
        assert_eq!(text, "200\t/with space/two.kdbx\n100\t/a/one.kdbx\n");
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(FILE_NAME)]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_damaged_file_gives_what_can_be_read_and_the_newest_time_per_path() {
        let dir = scratch("damaged");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(FILE_NAME),
            "garbage\n100\t/a/one.kdbx\nxx\t/b\n\t\n300\t\n200\t/a/one.kdbx\n",
        )
        .unwrap();
        let recents = Recents::load(dir.clone());
        assert_eq!(recents.items().len(), 1);
        assert_eq!(recents.items()[0].last_opened, 200);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn one_bad_byte_costs_one_line_not_the_list() {
        let dir = scratch("badbyte");
        std::fs::create_dir_all(&dir).unwrap();
        let mut bytes = b"300\t/a/one.kdbx\n200\t/a/caf".to_vec();
        bytes.push(0xE9); // not UTF-8
        bytes.extend_from_slice(b".kdbx\n100\t/a/three.kdbx\n");
        std::fs::write(dir.join(FILE_NAME), bytes).unwrap();
        let paths: Vec<_> = Recents::load(dir.clone())
            .items()
            .iter()
            .map(|r| r.path.clone())
            .collect();
        assert_eq!(
            paths,
            [PathBuf::from("/a/one.kdbx"), PathBuf::from("/a/three.kdbx")]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn lines_with_and_without_a_bookmark_are_read_and_it_survives_a_write() {
        let items = parse(b"200\t/a/one.kdbx\tAAEC/w==\n100\t/a/two.kdbx\n");
        assert_eq!(items[0].path, PathBuf::from("/a/one.kdbx"));
        assert_eq!(items[0].bookmark, Some(vec![0, 1, 2, 255]));
        assert_eq!(items[1].bookmark, None);

        let dir = scratch("bookmark");
        let mut recents = Recents::load(dir.clone());
        recents.touch(Path::new("/a/one.kdbx"), 100);
        recents.set_bookmark(Path::new("/a/one.kdbx"), Some(vec![0, 9, 10, 13]));
        recents.save().unwrap();
        let mut other = Recents::load(dir.clone());
        assert_eq!(other.items(), recents.items());
        // A later open without a bookmark keeps the one on disk.
        other.touch(Path::new("/a/one.kdbx"), 200);
        other.save().unwrap();
        assert_eq!(other.items()[0].bookmark, Some(vec![0, 9, 10, 13]));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_path_with_a_line_break_is_not_remembered() {
        let mut recents = Recents::load(scratch("odd"));
        recents.touch(Path::new("/a/bad\nname.kdbx"), 1);
        assert!(recents.items().is_empty());
        recents.touch(Path::new("/a/ok.kdbx"), 2);
        assert_eq!(recents.items().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_path_that_is_not_utf8_is_not_remembered() {
        use std::os::unix::ffi::OsStrExt;
        let dir = scratch("nonutf8");
        let mut recents = Recents::load(dir.clone());
        let odd = PathBuf::from(std::ffi::OsStr::from_bytes(b"/a/caf\xe9.kdbx"));
        recents.touch(&odd, 1);
        assert!(recents.items().is_empty(), "refused, not mangled");
        recents.touch(Path::new("/a/ok.kdbx"), 2);
        recents.save().unwrap();
        assert_eq!(Recents::load(dir.clone()).items().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_link_is_not_written_through() {
        let dir = scratch("symlink");
        let cfg = dir.join("cfg");
        std::fs::create_dir_all(&cfg).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "precious\n").unwrap();
        // Links at every name the old fixed temporary name could have had.
        for name in [
            format!("{FILE_NAME}.{}.tmp", std::process::id()),
            format!("{FILE_NAME}.tmp"),
        ] {
            std::os::unix::fs::symlink(&victim, cfg.join(name)).unwrap();
        }
        let mut recents = Recents::load(cfg.clone());
        recents.touch(Path::new("/x/y.kdbx"), 5);
        recents.save().unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious\n");
        assert_eq!(Recents::load(cfg).items().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn the_temporary_file_is_never_opened_through_a_link_or_over_a_file() {
        let dir = scratch("excl");
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "precious\n").unwrap();
        let link = dir.join("a.tmp");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let error = open_new_private(&link).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        let error = open_new_private(&victim).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious\n");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn saving_merges_what_another_instance_wrote() {
        let dir = scratch("merge");
        let mut first = Recents::load(dir.clone());
        let mut second = Recents::load(dir.clone());
        first.touch(Path::new("/a/one.kdbx"), 100);
        first.touch(Path::new("/a/shared.kdbx"), 150);
        first.save().unwrap();
        second.touch(Path::new("/a/two.kdbx"), 200);
        second.touch(Path::new("/a/shared.kdbx"), 120); // older than the other's
        second.save().unwrap();
        let on_disk = Recents::load(dir.clone());
        let listed: Vec<_> = on_disk
            .items()
            .iter()
            .map(|r| (r.path.to_string_lossy().into_owned(), r.last_opened))
            .collect();
        assert_eq!(
            listed,
            [
                ("/a/two.kdbx".to_owned(), 200),
                ("/a/shared.kdbx".to_owned(), 150),
                ("/a/one.kdbx".to_owned(), 100),
            ]
        );
        assert_eq!(second.items(), on_disk.items(), "memory follows the merge");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn without_a_config_folder_the_list_lives_in_memory_and_writes_nothing() {
        let mut recents = Recents::in_memory();
        recents.touch(Path::new("/a/one.kdbx"), 1);
        assert_eq!(recents.items().len(), 1);
        recents.save().unwrap();
        // Nothing was created under the shared temporary folder by this.
        assert!(!std::env::temp_dir().join("keedex-no-config").exists());
    }
}
