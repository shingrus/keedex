//! The browsers that may connect. What is kept of each is the SHA-256 of its pairing key, never
//! the key, and a name to show; the list is written to the settings file (`settings.rs`), not to
//! the database. At most [`MAX_PAIRED`] are kept: one more drops the oldest.

use std::sync::{Arc, Mutex, MutexGuard};

use keedex_browser_proto::{Key, sanitise_browser_name};

/// The most browsers that are paired at once.
pub const MAX_PAIRED: usize = 16;

/// One paired browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paired {
    /// [`Key::hash_hex`] of its key.
    pub hash: String,
    /// What it called itself, made fit to show.
    pub name: String,
}

/// The pairings in memory, shared by the listener's threads and the UI thread.
#[derive(Debug, Clone, Default)]
pub struct PairingStore(Arc<Mutex<Vec<Paired>>>);

impl PairingStore {
    pub fn new(paired: Vec<Paired>) -> Self {
        Self(Arc::new(Mutex::new(paired)))
    }

    fn paired(&self) -> MutexGuard<'_, Vec<Paired>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_paired(&self, key: &Key) -> bool {
        // What is compared is the hash of a random 256-bit key: a compare that stops at the
        // first difference tells nothing that helps to find a key.
        let hash = key.hash_hex();
        self.paired().iter().any(|known| known.hash == hash)
    }

    /// Pair a key (again: under its new name).
    pub fn add(&self, key: &Key, name: &str) {
        let hash = key.hash_hex();
        let mut paired = self.paired();
        paired.retain(|known| known.hash != hash);
        let surplus = (paired.len() + 1).saturating_sub(MAX_PAIRED);
        paired.drain(..surplus);
        paired.push(Paired {
            hash,
            name: sanitise_browser_name(name),
        });
    }

    pub fn remove(&self, hash: &str) {
        self.paired().retain(|known| known.hash != hash);
    }

    pub fn list(&self) -> Vec<Paired> {
        self.paired().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> Key {
        Key::from_bytes([byte; 32])
    }

    #[test]
    fn a_key_is_paired_until_it_is_removed_and_another_key_is_not() {
        let store = PairingStore::default();
        assert!(!store.is_paired(&key(1)));
        store.add(&key(1), "Chrome");
        assert!(store.is_paired(&key(1)));
        assert!(!store.is_paired(&key(2)));
        assert_eq!(
            store.list(),
            [Paired {
                hash: key(1).hash_hex(),
                name: "Chrome".into()
            }]
        );
        // The same key again is one pairing, under the new name.
        store.add(&key(1), "Brave");
        assert_eq!(store.list().len(), 1);
        assert_eq!(store.list()[0].name, "Brave");
        store.remove(&key(2).hash_hex());
        assert_eq!(store.list().len(), 1);
        store.remove(&key(1).hash_hex());
        assert!(!store.is_paired(&key(1)));
        assert!(store.list().is_empty());
    }

    #[test]
    fn the_seventeenth_browser_drops_the_oldest() {
        let store = PairingStore::default();
        for byte in 0..17 {
            store.add(&key(byte), "b");
        }
        assert_eq!(store.list().len(), MAX_PAIRED);
        assert!(!store.is_paired(&key(0)));
        assert!(store.is_paired(&key(1)) && store.is_paired(&key(16)));
    }
}
