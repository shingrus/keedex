//! What opening a file may cost, and what a file asks for, in plain types.
//!
//! `keepass` checks the key-derivation parameters, the decompressed size and the nesting of
//! groups of a file against limits before it does the expensive part. These types are ours, so
//! no `keepass` type is needed to set the limits or to read what was exceeded.

use std::fmt;

use keepass::config::KdfConfig;
use keepass::limits::{KdfLimit as ForkKdfLimit, OpenLimits as ForkLimits};

/// Limits on what opening (and saving) a database may cost. The defaults are those of `keepass`.
///
/// `#[non_exhaustive]`: start from [`OpenLimits::default`] and use the `with_*` methods.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenLimits {
    /// The most memory, in bytes, an Argon2 key derivation may use.
    pub max_kdf_memory_bytes: u64,
    /// The most lanes an Argon2 key derivation may use.
    pub max_kdf_parallelism: u32,
    /// The most work an Argon2 key derivation may do: memory in KiB times iterations.
    pub max_kdf_work: u64,
    /// The most rounds an AES-KDF key derivation may do.
    pub max_aes_rounds: u64,
    /// The most data, in bytes, that decompressing the payload may produce.
    pub max_decompressed_bytes: u64,
    /// How deeply groups may be nested, the root group being level 1. Also applies when saving.
    pub max_group_depth: u32,
}

impl Default for OpenLimits {
    fn default() -> Self {
        Self::from(&ForkLimits::default())
    }
}

impl From<&ForkLimits> for OpenLimits {
    fn from(limits: &ForkLimits) -> Self {
        Self {
            max_kdf_memory_bytes: limits.kdf.max_argon2_memory,
            max_kdf_parallelism: limits.kdf.max_argon2_parallelism,
            max_kdf_work: limits.kdf.max_argon2_work,
            max_aes_rounds: limits.kdf.max_aes_rounds,
            max_decompressed_bytes: limits.max_decompressed_size,
            max_group_depth: depth_to_u32(limits.max_group_depth),
        }
    }
}

impl OpenLimits {
    pub fn with_max_kdf_memory_bytes(mut self, bytes: u64) -> Self {
        self.max_kdf_memory_bytes = bytes;
        self
    }

    pub fn with_max_kdf_parallelism(mut self, lanes: u32) -> Self {
        self.max_kdf_parallelism = lanes;
        self
    }

    pub fn with_max_kdf_work(mut self, kib_times_iterations: u64) -> Self {
        self.max_kdf_work = kib_times_iterations;
        self
    }

    pub fn with_max_aes_rounds(mut self, rounds: u64) -> Self {
        self.max_aes_rounds = rounds;
        self
    }

    pub fn with_max_decompressed_bytes(mut self, bytes: u64) -> Self {
        self.max_decompressed_bytes = bytes;
        self
    }

    pub fn with_max_group_depth(mut self, levels: u32) -> Self {
        self.max_group_depth = levels;
        self
    }

    /// Raise (never lower) the key-derivation limits so that `request` is within them.
    pub fn allowing(mut self, request: &KdfRequest) -> Self {
        match *request {
            KdfRequest::Aes { rounds } => {
                self.max_aes_rounds = self.max_aes_rounds.max(rounds);
            }
            KdfRequest::Argon2d {
                memory_bytes,
                iterations,
                parallelism,
            }
            | KdfRequest::Argon2id {
                memory_bytes,
                iterations,
                parallelism,
            } => {
                self.max_kdf_memory_bytes = self.max_kdf_memory_bytes.max(memory_bytes);
                self.max_kdf_parallelism = self.max_kdf_parallelism.max(parallelism);
                self.max_kdf_work = self.max_kdf_work.max(argon2_work(memory_bytes, iterations));
            }
        }
        self
    }

    pub(crate) fn to_fork(&self) -> ForkLimits {
        let kdf = keepass::limits::KdfLimits::default()
            .with_max_argon2_memory(self.max_kdf_memory_bytes)
            .with_max_argon2_parallelism(self.max_kdf_parallelism)
            .with_max_argon2_work(self.max_kdf_work)
            .with_max_aes_rounds(self.max_aes_rounds);
        ForkLimits::default()
            .with_kdf(kdf)
            .with_max_decompressed_size(self.max_decompressed_bytes)
            .with_max_group_depth(usize::try_from(self.max_group_depth).unwrap_or(usize::MAX))
    }
}

/// Argon2 work as `keepass` counts it: memory in whole KiB times iterations, saturating.
fn argon2_work(memory_bytes: u64, iterations: u64) -> u64 {
    (memory_bytes / 1024).saturating_mul(iterations)
}

/// A depth from `keepass` as the `u32` we use everywhere; `usize::MAX` ("no limit") saturates.
pub(crate) fn depth_to_u32(depth: usize) -> u32 {
    u32::try_from(depth).unwrap_or(u32::MAX)
}

/// The key derivation a file asks for, read from its unauthenticated header.
///
/// Not `#[non_exhaustive]` on purpose: `vault` converts it to its own type and should fail to
/// compile when a kind is added here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfRequest {
    /// AES-KDF.
    Aes { rounds: u64 },
    /// Argon2d.
    Argon2d {
        memory_bytes: u64,
        iterations: u64,
        parallelism: u32,
    },
    /// Argon2id.
    Argon2id {
        memory_bytes: u64,
        iterations: u64,
        parallelism: u32,
    },
}

impl KdfRequest {
    /// `None` for a key derivation this crate does not know about.
    pub(crate) fn from_config(config: &KdfConfig) -> Option<Self> {
        match config {
            KdfConfig::Aes { rounds } => Some(Self::Aes { rounds: *rounds }),
            KdfConfig::Argon2 {
                iterations,
                memory,
                parallelism,
                ..
            } => Some(Self::Argon2d {
                memory_bytes: *memory,
                iterations: *iterations,
                parallelism: *parallelism,
            }),
            KdfConfig::Argon2id {
                iterations,
                memory,
                parallelism,
                ..
            } => Some(Self::Argon2id {
                memory_bytes: *memory,
                iterations: *iterations,
                parallelism: *parallelism,
            }),
            _ => None,
        }
    }
}

impl fmt::Display for KdfRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Aes { rounds } => write!(f, "AES-KDF with {rounds} rounds"),
            Self::Argon2d {
                memory_bytes,
                iterations,
                parallelism,
            } => write!(
                f,
                "Argon2d with {} of memory, {iterations} passes and {parallelism} lanes",
                format_bytes(*memory_bytes)
            ),
            Self::Argon2id {
                memory_bytes,
                iterations,
                parallelism,
            } => write!(
                f,
                "Argon2id with {} of memory, {iterations} passes and {parallelism} lanes",
                format_bytes(*memory_bytes)
            ),
        }
    }
}

/// `2 GiB`, `64 MiB`, `100 KiB` when exact, otherwise `n bytes`.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [(&str, u64); 3] = [("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)];
    for (name, size) in UNITS {
        if bytes >= size && bytes.is_multiple_of(size) {
            return format!("{} {name}", bytes / size);
        }
    }
    format!("{bytes} bytes")
}

/// Which key-derivation limit a file exceeds, with the value of the limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfLimit {
    /// Argon2 memory above the limit, in bytes.
    Argon2Memory { max_bytes: u64 },
    /// Argon2 lanes above the limit.
    Argon2Parallelism { max: u32 },
    /// Argon2 work (memory in KiB times iterations) above the limit.
    Argon2Work { max: u64 },
    /// AES-KDF rounds above the limit.
    AesRounds { max: u64 },
}

impl KdfLimit {
    /// `None` for what is not one of the limits that can be raised: parameters Argon2 cannot run
    /// at all (and anything `keepass` adds later).
    pub(crate) fn from_fork(limit: &ForkKdfLimit) -> Option<Self> {
        match limit {
            ForkKdfLimit::Argon2Memory { max } => Some(Self::Argon2Memory { max_bytes: *max }),
            ForkKdfLimit::Argon2Parallelism { max } => Some(Self::Argon2Parallelism { max: *max }),
            ForkKdfLimit::Argon2Work { max } => Some(Self::Argon2Work { max: *max }),
            ForkKdfLimit::AesRounds { max } => Some(Self::AesRounds { max: *max }),
            _ => None,
        }
    }
}

impl fmt::Display for KdfLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Argon2Memory { max_bytes } => {
                write!(f, "memory limit of {}", format_bytes(*max_bytes))
            }
            Self::Argon2Parallelism { max } => write!(f, "limit of {max} lanes"),
            Self::Argon2Work { max } => {
                write!(f, "work limit of {max} (memory in KiB times passes)")
            }
            Self::AesRounds { max } => write!(f, "limit of {max} rounds"),
        }
    }
}
