//! Safe saving to disk, and changing the credentials a database is saved with.
//!
//! A save is the following sequence; whatever fails, the file under the real name is either the
//! old complete file or the new complete file, never anything in between, and nothing but
//! the (possibly refreshed) `.bak` is left next to it:
//!
//! 1. Resolve the target: a symlink is followed, so the file it points to is written and the
//!    link stays a link.
//! 2. Look at what is on disk: is it a regular file, is it the file this vault read or wrote
//!    last (SHA-256 and length, not the modification time)? A foreign change stops the save
//!    with [`Error::FileChanged`] unless the caller chose to overwrite (the merge step goes in
//!    `Vault::reconcile`).
//! 3. Serialise to bytes in memory ([`Vault::to_bytes`]), then **verify** them: parse them again
//!    with the vault's own credentials and options. A file that cannot be reopened never
//!    reaches the disk ([`Error::SaveVerification`]). This costs one more key derivation, so a
//!    save takes about twice as long as [`Vault::to_bytes`] alone.
//! 4. Write a temporary file in the same directory (hidden, unpredictable name, created
//!    exclusively and owner-only, never through an existing link), `write_all`, `sync_all`.
//! 5. Look at the target once more (the key derivations took time) and keep one previous copy as
//!    `<name>.bak`: a hard link to the old file, or a copy where hard links do not work, put in
//!    place by rename so that the backup too is always complete.
//! 6. Rename the temporary file over the target, then fsync the directory (unix).
//!
//! Only after step 6 does the vault count as saved: not dirty, new fingerprint, new path.

use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use kdbx::Credentials;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::options::OpenOptions;
use crate::vault::Vault;

/// What a save did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SaveOutcome {
    /// The database was written to disk.
    Saved,
    /// Nothing was written: the vault has no unsaved changes and the file on disk is the one it
    /// read or wrote last.
    NothingToSave,
}

/// How the vault saves. Settable with [`Vault::set_save_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SaveOptions {
    /// Keep the file that is replaced as `<name>.bak` next to it (one copy, replaced on each
    /// save). Default `true`.
    pub backup: bool,
}

impl Default for SaveOptions {
    fn default() -> Self {
        Self { backup: true }
    }
}

impl SaveOptions {
    pub fn with_backup(mut self, backup: bool) -> Self {
        self.backup = backup;
        self
    }
}

/// What protects the database, without the secrets themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CredentialsSummary {
    pub has_password: bool,
    pub has_key_file: bool,
}

/// SHA-256 and length of a file's bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fingerprint {
    sha256: [u8; 32],
    len: u64,
}

impl Fingerprint {
    pub(crate) fn of(bytes: &[u8]) -> Self {
        Self {
            sha256: Sha256::digest(bytes).into(),
            len: bytes.len() as u64,
        }
    }

    fn of_reader(mut reader: impl Read) -> io::Result<Self> {
        let mut hasher = Sha256::new();
        let mut len = 0u64;
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    hasher.update(&buffer[..n]);
                    len += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(Self {
            sha256: hasher.finalize().into(),
            len,
        })
    }
}

/// What the vault remembers about the file it came from, and how it saves.
#[derive(Debug, Default)]
pub(crate) struct SaveState {
    /// The file as the vault read or wrote it last. `None` when the vault has no file.
    pub(crate) fingerprint: Option<Fingerprint>,
    pub(crate) options: SaveOptions,
}

/// The file at the target as it is now.
struct OnDisk {
    fingerprint: Fingerprint,
    metadata: Metadata,
}

impl Vault {
    /// Write the database to the file it was opened from, or last saved to.
    ///
    /// Returns [`Error::NoPath`] if the vault has no file (made by [`Vault::from_bytes`] or
    /// [`Vault::create`]; use [`Vault::save_as`]). If the file on disk is no longer the one the
    /// vault read or wrote last, nothing is written and the answer is [`Error::FileChanged`]
    /// ([`Vault::save_overwriting`] saves anyway). A file that has disappeared is created again.
    /// A vault without unsaved changes whose file is unchanged returns
    /// [`SaveOutcome::NothingToSave`].
    ///
    /// The bytes are verified before the disk is touched, which costs one more key derivation
    /// (see [`Error::SaveVerification`]). The file that is replaced is kept as `<name>.bak`
    /// unless [`SaveOptions::backup`] is off. If the path is a symlink, the file it points to is
    /// written. On unix the permissions of the existing file are kept (a new file is `0600`); a
    /// file without any write permission is refused.
    ///
    /// On any failure the original file is intact and no temporary file is left behind.
    pub fn save(&mut self) -> Result<SaveOutcome> {
        let path = self.path.clone().ok_or(Error::NoPath)?;
        self.write_to(&path, false)
    }

    /// Like [`Vault::save`], but does not stop at a file that changed on disk: it replaces it.
    /// The replaced version is kept as `<name>.bak` (if backups are on), so the other writer's
    /// copy is not lost. For a shell's "overwrite anyway".
    pub fn save_overwriting(&mut self) -> Result<SaveOutcome> {
        let path = self.path.clone().ok_or(Error::NoPath)?;
        self.write_to(&path, true)
    }

    /// Write the database to `path` and make that the vault's path.
    ///
    /// A file that already exists there, and is not the vault's own file, is refused with
    /// [`Error::FileExists`] ([`Vault::save_as_overwriting`] replaces it). `path` equal to the
    /// vault's own path behaves like [`Vault::save`]. The vault keeps its old path if this fails.
    pub fn save_as(&mut self, path: impl AsRef<Path>) -> Result<SaveOutcome> {
        self.write_to(path.as_ref(), false)
    }

    /// Like [`Vault::save_as`], but replaces a file that exists at `path` (keeping it as
    /// `<name>.bak` if backups are on).
    pub fn save_as_overwriting(&mut self, path: impl AsRef<Path>) -> Result<SaveOutcome> {
        self.write_to(path.as_ref(), true)
    }

    /// Change how the vault saves.
    pub fn set_save_options(&mut self, options: SaveOptions) {
        self.save.options = options;
    }

    /// How the vault saves.
    pub fn save_options(&self) -> &SaveOptions {
        &self.save.options
    }

    /// Change the master password and/or key file the next save uses. The vault becomes dirty.
    ///
    /// Credentials with neither a password nor a key file are refused with
    /// [`Error::NoCredentials`] and nothing changes. As when creating a database, and as in
    /// KeePassXC, an empty password next to a key file counts as no password; an empty password
    /// alone is a password. The old credentials are wiped when dropped. The key file is first
    /// read when saving, where a bad one is [`Error::KeyFile`].
    pub fn set_credentials(&mut self, credentials: Credentials) -> Result<()> {
        if credentials.is_empty() {
            return Err(Error::NoCredentials);
        }
        self.credentials = credentials.without_empty_password();
        self.dirty = true;
        Ok(())
    }

    /// What protects the database now (after [`Vault::set_credentials`], what will protect it
    /// once saved).
    pub fn credentials_summary(&self) -> CredentialsSummary {
        CredentialsSummary {
            has_password: self.credentials.has_password(),
            has_key_file: self.credentials.has_key_file(),
        }
    }

    /// The whole save; see the module documentation. `overwrite` skips the check for a changed
    /// file (own path) and allows replacing a file that is not the vault's own (another path).
    fn write_to(&mut self, requested: &Path, overwrite: bool) -> Result<SaveOutcome> {
        let target = resolve_target(requested)?;
        let current = inspect(&target)?;
        let own = self
            .path
            .as_deref()
            .and_then(|p| resolve_target(p).ok())
            .is_some_and(|p| p == target);

        if let Some(on_disk) = &current {
            if own {
                if self.save.fingerprint.as_ref() != Some(&on_disk.fingerprint) {
                    if !overwrite {
                        self.reconcile(&target, on_disk)?;
                    }
                } else if !self.dirty {
                    return Ok(SaveOutcome::NothingToSave);
                }
            } else if !overwrite {
                return Err(Error::FileExists);
            }
            if on_disk.metadata.permissions().readonly() {
                return Err(Error::Io {
                    path: target,
                    source: io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "the file is read-only",
                    ),
                });
            }
        }

        let bytes = self.to_bytes()?;
        verify_bytes(&bytes, &self.credentials, &self.options)?;
        let written = Fingerprint::of(&bytes);

        let judged = current.as_ref().map(|c| c.fingerprint.clone());
        let permissions = current.as_ref().map(|c| c.metadata.permissions());
        let backup = self.save.options.backup;
        commit(&target, &bytes, permissions, backup, || {
            if overwrite {
                return Ok(());
            }
            // The key derivations took time: has anything happened to the file since?
            let now = inspect(&target)?.map(|c| c.fingerprint);
            if now == judged {
                Ok(())
            } else if own {
                Err(Error::FileChanged)
            } else {
                Err(Error::FileExists)
            }
        })?;

        self.save.fingerprint = Some(written);
        self.dirty = false;
        self.path = Some(requested.to_path_buf());
        Ok(SaveOutcome::Saved)
    }

    /// The file on disk is not the one this vault read or wrote last. This is where merging the
    /// two goes: it would read `target`, merge it into the database (through `db_mut`) and
    /// return `Ok(())` so that the save goes on with the merged database. Until then a changed
    /// file is an error and nothing is written.
    fn reconcile(&mut self, _target: &Path, _on_disk: &OnDisk) -> Result<()> {
        Err(Error::FileChanged)
    }
}

/// Parse `bytes` again with the credentials and options they were made with. Nothing else is
/// compared: the point is that what is about to replace a good file can be opened again.
///
/// Costs one key derivation.
pub(crate) fn verify_bytes(
    bytes: &[u8],
    credentials: &Credentials,
    options: &OpenOptions,
) -> Result<()> {
    kdbx::open_resolved_with_limits(bytes, credentials, &options.into())
        .map(drop)
        .map_err(|error| Error::SaveVerification(Error::from(error).to_string()))
}

/// The real file for `path`: every symlink followed, also a dangling one (its target is then
/// created) and also when the file itself does not exist yet (its directory is resolved).
fn resolve_target(path: &Path) -> Result<PathBuf> {
    let io = |source: io::Error| Error::Io {
        path: path.to_path_buf(),
        source,
    };
    match fs::canonicalize(path) {
        Ok(resolved) => return Ok(resolved),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io(e)),
    }
    // Missing, or a link to something missing.
    let mut current = std::path::absolute(path).map_err(io)?;
    let mut hops = 0;
    loop {
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > 40 {
                    return Err(io(io::Error::other("too many levels of symbolic links")));
                }
                let link = fs::read_link(&current).map_err(io)?;
                current = current
                    .parent()
                    .map(|parent| parent.join(&link))
                    .unwrap_or(link);
            }
            Ok(_) => return fs::canonicalize(&current).map_err(io),
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(io(e)),
        }
    }
    let (Some(parent), Some(name)) = (current.parent(), current.file_name()) else {
        return Err(io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a file name",
        )));
    };
    Ok(fs::canonicalize(parent).map_err(io)?.join(name))
}

/// The file at `target`: `None` if there is none, an error if it is not a regular file.
fn inspect(target: &Path) -> Result<Option<OnDisk>> {
    let io = |source: io::Error| Error::Io {
        path: target.to_path_buf(),
        source,
    };
    let metadata = match fs::metadata(target) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(e)),
    };
    if !metadata.is_file() {
        return Err(io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        )));
    }
    let file = match File::open(target) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(e)),
    };
    let fingerprint = Fingerprint::of_reader(file).map_err(io)?;
    Ok(Some(OnDisk {
        fingerprint,
        metadata,
    }))
}

/// Removes a file when dropped, unless it was given away with [`Cleanup::disarm`].
struct Cleanup(Option<PathBuf>);

impl Cleanup {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// A fresh name next to `target`: `.<name>.<16 hex digits>.<suffix>`.
fn temp_path(target: &Path, suffix: &str) -> io::Result<PathBuf> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|e| io::Error::other(e.to_string()))?;
    let mut name = OsString::from(".");
    name.push(target.file_name().unwrap_or_default());
    name.push(format!(
        ".{}.{suffix}",
        random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ));
    Ok(target.with_file_name(name))
}

/// Create a file exclusively (an existing file, or link, of that name is an error, never
/// followed), owner-only on unix.
fn create_exclusive(path: &Path) -> io::Result<File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// A new temporary file next to `target`, with the guard that removes it.
fn create_temp(target: &Path, suffix: &str) -> Result<(File, PathBuf, Cleanup)> {
    let mut last = None;
    for _ in 0..16 {
        let path = temp_path(target, suffix).map_err(|source| Error::Io {
            path: target.to_path_buf(),
            source,
        })?;
        match create_exclusive(&path) {
            Ok(file) => {
                let guard = Cleanup(Some(path.clone()));
                return Ok((file, path, guard));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some(path),
            Err(source) => return Err(Error::Io { path, source }),
        }
    }
    Err(Error::Io {
        path: last.unwrap_or_else(|| target.to_path_buf()),
        source: io::Error::from(io::ErrorKind::AlreadyExists),
    })
}

/// Steps 4 to 6 of the module documentation. `recheck` runs after the temporary file is
/// complete and before anything of the target is touched.
fn commit(
    target: &Path,
    bytes: &[u8],
    permissions: Option<fs::Permissions>,
    backup: bool,
    recheck: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let (mut file, temp, mut guard) = create_temp(target, "tmp")?;
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| Error::Io { path, source }
    };
    if let Some(permissions) = permissions {
        file.set_permissions(permissions).map_err(io(&temp))?;
    }
    file.write_all(bytes).map_err(io(&temp))?;
    file.sync_all().map_err(io(&temp))?;
    drop(file);

    recheck()?;
    if backup {
        make_backup(target)?;
    }
    fs::rename(&temp, target).map_err(io(target))?;
    guard.disarm();
    sync_directory(target);
    Ok(())
}

/// Keep the file at `target`, if there is one, as `<name>.bak`, replacing the old backup
/// atomically: the new backup is made under a temporary name and renamed into place.
fn make_backup(target: &Path) -> Result<()> {
    let mut backup = target.as_os_str().to_owned();
    backup.push(".bak");
    let backup = PathBuf::from(backup);
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| Error::Io { path, source }
    };

    // A hard link first: instant, and the old inode lives on under the backup name when the
    // new file is renamed over the target (nothing writes into it in place).
    let mut linked = None;
    for _ in 0..16 {
        let candidate = temp_path(target, "bak.tmp").map_err(io(target))?;
        match fs::hard_link(target, &candidate) {
            Ok(()) => {
                linked = Some(candidate);
                break;
            }
            // Nothing to keep.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            // No hard links here (a network or cloud-synced folder, FAT, permissions): copy.
            Err(_) => break,
        }
    }
    let (staged, mut guard) = match linked {
        Some(path) => {
            let guard = Cleanup(Some(path.clone()));
            (path, guard)
        }
        None => {
            let mut source = match File::open(target) {
                Ok(source) => source,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(io(target)(e)),
            };
            let (mut copy, path, guard) = create_temp(target, "bak.tmp")?;
            io::copy(&mut source, &mut copy).map_err(io(&path))?;
            let permissions = source.metadata().map_err(io(target))?.permissions();
            copy.set_permissions(permissions).map_err(io(&path))?;
            copy.sync_all().map_err(io(&path))?;
            (path, guard)
        }
    };
    fs::rename(&staged, &backup).map_err(io(&backup))?;
    guard.disarm();
    Ok(())
}

/// Make the rename durable. Best effort: the file itself is already synced, and some
/// filesystems cannot sync a directory.
fn sync_directory(target: &Path) {
    #[cfg(unix)]
    if let Some(parent) = target.parent()
        && let Ok(directory) = File::open(parent)
    {
        let _ = directory.sync_all();
    }
    #[cfg(not(unix))]
    let _ = target;
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "save-unit-test";

    fn bytes() -> (Vec<u8>, Credentials) {
        let credentials = Credentials::password(PASSWORD);
        let vault = Vault::create(&credentials, "Verify").unwrap();
        (vault.to_bytes().unwrap(), credentials)
    }

    #[test]
    fn good_bytes_verify() {
        let (bytes, credentials) = bytes();
        verify_bytes(&bytes, &credentials, &OpenOptions::default()).unwrap();
    }

    #[test]
    fn corrupted_bytes_do_not_verify() {
        let (bytes, credentials) = bytes();
        let options = OpenOptions::default();

        let mut flipped = bytes.clone();
        let last = flipped.len() - 40;
        flipped[last] ^= 0xff;
        let truncated = bytes[..bytes.len() / 2].to_vec();
        for (what, damaged) in [
            ("flipped", flipped),
            ("truncated", truncated),
            ("empty", Vec::new()),
            ("garbage", b"this is not a database".to_vec()),
        ] {
            match verify_bytes(&damaged, &credentials, &options) {
                Err(Error::SaveVerification(text)) => {
                    assert!(!text.is_empty(), "{what}");
                    assert!(!text.contains(PASSWORD), "{what}");
                }
                other => panic!("{what}: expected SaveVerification, got {other:?}"),
            }
        }
    }

    #[test]
    fn bytes_made_with_other_credentials_do_not_verify() {
        let (bytes, _) = bytes();
        assert!(matches!(
            verify_bytes(
                &bytes,
                &Credentials::password("other"),
                &OpenOptions::default()
            ),
            Err(Error::SaveVerification(_))
        ));
    }

    #[test]
    fn bytes_over_the_options_do_not_verify() {
        let (bytes, credentials) = bytes();
        let options = OpenOptions::default().with_max_decompressed_bytes(10);
        match verify_bytes(&bytes, &credentials, &options) {
            Err(Error::SaveVerification(text)) => assert!(text.contains("decompressed"), "{text}"),
            other => panic!("expected SaveVerification, got {other:?}"),
        }
    }

    #[test]
    fn a_fingerprint_tells_content_and_length() {
        let a = Fingerprint::of(b"abc");
        assert_eq!(a, Fingerprint::of_reader(&b"abc"[..]).unwrap());
        assert_ne!(a, Fingerprint::of(b"abd"));
        assert_ne!(a, Fingerprint::of(b"abc "));
        assert_eq!(Fingerprint::of(b"").len, 0);
    }
}
