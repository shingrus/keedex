//! The databases opened before, kept in a small settings file in the platform's config folder.
//!
//! The file holds only a path and a time per line, nothing secret: no password, no key file
//! content, no key file path. It is written with mode 0600 (owner only) on Unix, replaced
//! atomically (written beside, then renamed), and a damaged or missing file is simply an empty
//! list: the app starts on the first-run screen instead of failing.

use std::io::Write;
use std::path::{Path, PathBuf};

/// How many databases are remembered.
pub const MAX_RECENT: usize = 10;

const FILE_NAME: &str = "recent.txt";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recent {
    pub path: PathBuf,
    /// Unix seconds of the last time it was opened.
    pub last_opened: i64,
}

/// The remembered databases, most recent first, and where they are kept.
#[derive(Debug)]
pub struct Recents {
    dir: PathBuf,
    items: Vec<Recent>,
}

/// The folder for the app's settings: `$KEEDEX_DESKTOP_CONFIG_DIR` if set (tests, the self-test),
/// else `Keedex` in the platform's config folder.
pub fn config_dir() -> Option<PathBuf> {
    match std::env::var_os("KEEDEX_DESKTOP_CONFIG_DIR") {
        Some(dir) if !dir.is_empty() => Some(PathBuf::from(dir)),
        _ => dirs::config_dir().map(|dir| dir.join("Keedex")),
    }
}

impl Recents {
    pub fn load(dir: PathBuf) -> Self {
        let items = std::fs::read_to_string(dir.join(FILE_NAME))
            .map(|text| parse(&text))
            .unwrap_or_default();
        Self { dir, items }
    }

    pub fn items(&self) -> &[Recent] {
        &self.items
    }

    pub fn most_recent(&self) -> Option<&Recent> {
        self.items.first()
    }

    /// Note that `path` was opened at `now`: it moves to the front. Paths that cannot be written
    /// on one line are not remembered.
    pub fn touch(&mut self, path: &Path, now: i64) {
        if path.to_string_lossy().contains(['\n', '\r', '\t']) {
            return;
        }
        self.items.retain(|item| item.path != path);
        self.items.insert(
            0,
            Recent {
                path: path.to_path_buf(),
                last_opened: now,
            },
        );
        self.items.truncate(MAX_RECENT);
    }

    pub fn save(&self) -> std::io::Result<()> {
        create_private_dir(&self.dir)?;
        let target = self.dir.join(FILE_NAME);
        let temp = self
            .dir
            .join(format!("{FILE_NAME}.{}.tmp", std::process::id()));
        let mut file = private_file(&temp)?;
        file.write_all(render(&self.items).as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, &target).inspect_err(|_| {
            let _ = std::fs::remove_file(&temp);
        })
    }
}

fn render(items: &[Recent]) -> String {
    let mut out = String::new();
    for item in items {
        out.push_str(&format!("{}\t{}\n", item.last_opened, item.path.display()));
    }
    out
}

fn parse(text: &str) -> Vec<Recent> {
    let mut items: Vec<Recent> = Vec::new();
    for line in text.lines() {
        let Some((time, path)) = line.split_once('\t') else {
            continue;
        };
        let (Ok(last_opened), false) = (time.parse::<i64>(), path.is_empty()) else {
            continue;
        };
        let path = PathBuf::from(path);
        if items.iter().all(|item| item.path != path) {
            items.push(Recent { path, last_opened });
        }
    }
    items.sort_by_key(|item| std::cmp::Reverse(item.last_opened));
    items.truncate(MAX_RECENT);
    items
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(unix)]
fn private_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn private_file(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::create(path)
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
        // Nothing but paths and times is in the file.
        let text = std::fs::read_to_string(dir.join(FILE_NAME)).unwrap();
        assert_eq!(text, "200\t/with space/two.kdbx\n100\t/a/one.kdbx\n");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_damaged_file_gives_what_can_be_read() {
        let dir = scratch("damaged");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(FILE_NAME),
            "garbage\n100\t/a/one.kdbx\nxx\t/b\n\t\n300\t\n200\t/a/one.kdbx\n",
        )
        .unwrap();
        let recents = Recents::load(dir.clone());
        assert_eq!(recents.items().len(), 1);
        assert_eq!(recents.items()[0].last_opened, 100);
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
}
