//! What opening a file may cost, and what a file asks for, in plain types.
//!
//! `keepass` checks the key-derivation parameters, the decompressed size and the nesting of
//! groups of a file against limits before it does the expensive part. These types are ours, so
//! no `keepass` type is needed to set the limits or to read what was exceeded.

use std::fmt;

use keepass::config::KdfConfig;
use keepass::limits::{KdfLimit as ForkKdfLimit, OpenLimits as ForkLimits};

/// How much a file may ask for when it is opened (`vault` calls it `OpenOptions`). The defaults
/// are those of `keepass`; raise what the user agrees to.
///
/// The vault remembers the limits it opened a file with and saves with them: the group-depth
/// limit also applies to saving, so a database opened with a raised depth can be saved again.
///
/// `#[non_exhaustive]`: start from [`OpenLimits::default`] and use the `with_*` methods.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenLimits {
    /// The most memory, in bytes, an Argon2 key derivation may use. Default 1 GiB.
    pub max_kdf_memory_bytes: u64,
    /// The most lanes an Argon2 key derivation may use. Default 64.
    pub max_kdf_parallelism: u32,
    /// The most work an Argon2 key derivation may do: memory in KiB times iterations.
    /// Default 64 GiB·passes, which is 64 × 1024 × 1024.
    pub max_kdf_work: u64,
    /// The most rounds an AES-KDF key derivation may do. Default 500 million.
    pub max_aes_rounds: u64,
    /// The most data, in bytes, that decompressing the database may produce. Default 1 GiB.
    ///
    /// Checked when opening only. A database that grows past it afterwards (or a KDBX 3 file
    /// that is upgraded when saved, which moves its attachments into the counted payload)
    /// serialises without complaint; `Vault::save` then refuses to write it with
    /// `Error::SaveVerification` (whose `reason` is `Error::TooLarge`), because the file would
    /// not open again with these limits. `Vault::set_open_options` raises the limit of a vault
    /// that is already open, so that its changes can be saved.
    pub max_decompressed_bytes: u64,
    /// How deeply groups may be nested, the root group being level 1. Default 128. Also applies
    /// when saving.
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
    #[must_use]
    pub fn with_max_kdf_memory_bytes(mut self, bytes: u64) -> Self {
        self.max_kdf_memory_bytes = bytes;
        self
    }

    #[must_use]
    pub fn with_max_kdf_parallelism(mut self, lanes: u32) -> Self {
        self.max_kdf_parallelism = lanes;
        self
    }

    #[must_use]
    pub fn with_max_kdf_work(mut self, kib_times_iterations: u64) -> Self {
        self.max_kdf_work = kib_times_iterations;
        self
    }

    #[must_use]
    pub fn with_max_aes_rounds(mut self, rounds: u64) -> Self {
        self.max_aes_rounds = rounds;
        self
    }

    #[must_use]
    pub fn with_max_decompressed_bytes(mut self, bytes: u64) -> Self {
        self.max_decompressed_bytes = bytes;
        self
    }

    #[must_use]
    pub fn with_max_group_depth(mut self, levels: u32) -> Self {
        self.max_group_depth = levels;
        self
    }

    /// Raise (never lower) the key-derivation limits just enough to accept `request`: what a
    /// shell does after the user agrees to what `Error::KdfTooExpensive` says.
    pub fn allowing_kdf(mut self, request: &KdfRequest) -> Self {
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
/// Memory is in bytes. For Argon2, "passes" are iterations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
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
    /// Whether the key derivation can be run at all, whatever the limits are.
    ///
    /// Argon2 takes its memory as a count of KiB and its passes as a count, both 32 bits wide:
    /// a request for 4 TiB of memory or more, or for more than `u32::MAX` passes, can never be
    /// opened (nor written). AES-KDF and every other request can be run, however expensive.
    /// This is the same rule `keepass` applies (it reports it as
    /// `KdfLimit::Argon2UnsupportedMemory` or `Argon2UnsupportedIterations`, after the limits
    /// that can be raised); checking the request itself puts it before them.
    pub fn is_runnable(&self) -> bool {
        match *self {
            Self::Aes { .. } => true,
            Self::Argon2d {
                memory_bytes,
                iterations,
                ..
            }
            | Self::Argon2id {
                memory_bytes,
                iterations,
                ..
            } => u32::try_from(memory_bytes / 1024).is_ok() && u32::try_from(iterations).is_ok(),
        }
    }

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
            Self::Aes { rounds } => {
                write!(
                    f,
                    "AES-KDF with {rounds} {}",
                    plural(*rounds, "round", "rounds")
                )
            }
            Self::Argon2d {
                memory_bytes,
                iterations,
                parallelism,
            } => write!(
                f,
                "Argon2d with {} of memory, {iterations} {} and {parallelism} {}",
                format_bytes(*memory_bytes),
                plural(*iterations, "pass", "passes"),
                plural(u64::from(*parallelism), "lane", "lanes"),
            ),
            Self::Argon2id {
                memory_bytes,
                iterations,
                parallelism,
            } => write!(
                f,
                "Argon2id with {} of memory, {iterations} {} and {parallelism} {}",
                format_bytes(*memory_bytes),
                plural(*iterations, "pass", "passes"),
                plural(u64::from(*parallelism), "lane", "lanes"),
            ),
        }
    }
}

/// The singular for exactly one, the plural otherwise.
fn plural(count: u64, one: &'static str, many: &'static str) -> &'static str {
    if count == 1 { one } else { many }
}

/// A size for people: `1 byte`, `512 bytes`, `100 KiB`, `64 MiB`, `1.5 GiB`, `8 TiB`.
///
/// The largest unit (KiB to TiB) that the size reaches is used. A whole number of the unit is
/// written as it is; anything else is rounded to one decimal (`1.5 GiB`, `1.4 GiB` for 1.37 GiB,
/// and a size a few bytes over a whole unit reads as that unit), so a size is never spelled as
/// a huge count of a smaller unit. Below 1 KiB it is a count of bytes.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [(&str, u64); 4] = [
        ("KiB", 1 << 10),
        ("MiB", 1 << 20),
        ("GiB", 1 << 30),
        ("TiB", 1 << 40),
    ];
    if bytes < UNITS[0].1 {
        return format!("{bytes} {}", plural(bytes, "byte", "bytes"));
    }
    // The largest unit the size reaches; rounding 1023.96 MiB to 1024.0 moves it up one unit.
    let mut index = UNITS
        .iter()
        .rposition(|&(_, size)| bytes >= size)
        .unwrap_or(0);
    let tenths = |size: u64| (u128::from(bytes) * 10 + u128::from(size) / 2) / u128::from(size);
    while index + 1 < UNITS.len() && tenths(UNITS[index].1) >= 10 * 1024 {
        index += 1;
    }
    let (name, size) = UNITS[index];
    let tenths = tenths(size);
    if tenths % 10 == 0 {
        format!("{} {name}", tenths / 10)
    } else {
        format!("{}.{} {name}", tenths / 10, tenths % 10)
    }
}

/// Which key-derivation limit a file exceeds, with the value of the limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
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
            Self::Argon2Parallelism { max } => {
                write!(
                    f,
                    "limit of {max} {}",
                    plural(u64::from(*max), "lane", "lanes")
                )
            }
            Self::Argon2Work { max } => {
                write!(f, "work limit of {max} (memory in KiB times passes)")
            }
            Self::AesRounds { max } => {
                write!(f, "limit of {max} {}", plural(*max, "round", "rounds"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::config::DatabaseConfig;
    use keepass::limits::KdfLimits;

    const KIB: u64 = 1 << 10;
    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;
    const TIB: u64 = 1 << 40;

    #[test]
    fn sizes_use_the_largest_unit_and_at_most_one_decimal() {
        for (bytes, shown) in [
            (0, "0 bytes"),
            (1, "1 byte"),
            (2, "2 bytes"),
            (1023, "1023 bytes"),
            (KIB, "1 KiB"),
            (100 * KIB, "100 KiB"),
            (KIB + KIB / 2, "1.5 KiB"),
            (MIB, "1 MiB"),
            (64 * MIB, "64 MiB"),
            (1536 * MIB, "1.5 GiB"),
            (GIB, "1 GiB"),
            (2 * GIB, "2 GiB"),
            (GIB + GIB / 4, "1.3 GiB"),
            (1000 * MIB, "1000 MiB"),
            (TIB, "1 TiB"),
            (8 * TIB, "8 TiB"),
            (TIB + TIB / 2, "1.5 TiB"),
            (1024 * TIB, "1024 TiB"),
            (u64::MAX, "16777216 TiB"),
        ] {
            assert_eq!(format_bytes(bytes), shown, "{bytes}");
        }
        // Not a huge count of a smaller unit, and never a rounded-up "1024.0" of the unit below.
        assert_eq!(format_bytes(MIB + 1), "1 MiB");
        assert_eq!(format_bytes(GIB - 1), "1 GiB");
        assert_eq!(format_bytes(GIB - 10 * KIB), "1 GiB");
        assert_eq!(format_bytes(GIB - 100 * KIB), "1023.9 MiB");
        assert_eq!(format_bytes(903 * MIB + 819 * KIB), "903.8 MiB");
    }

    #[test]
    fn counts_are_singular_for_one() {
        let argon = |iterations, parallelism| KdfRequest::Argon2id {
            memory_bytes: MIB,
            iterations,
            parallelism,
        };
        assert_eq!(
            argon(1, 1).to_string(),
            "Argon2id with 1 MiB of memory, 1 pass and 1 lane"
        );
        assert_eq!(
            argon(2, 3).to_string(),
            "Argon2id with 1 MiB of memory, 2 passes and 3 lanes"
        );
        assert_eq!(
            KdfRequest::Aes { rounds: 1 }.to_string(),
            "AES-KDF with 1 round"
        );
        assert_eq!(
            KdfRequest::Aes { rounds: 6000 }.to_string(),
            "AES-KDF with 6000 rounds"
        );
        assert_eq!(
            KdfLimit::Argon2Parallelism { max: 1 }.to_string(),
            "limit of 1 lane"
        );
        assert_eq!(
            KdfLimit::Argon2Parallelism { max: 64 }.to_string(),
            "limit of 64 lanes"
        );
        assert_eq!(
            KdfLimit::AesRounds { max: 1 }.to_string(),
            "limit of 1 round"
        );
    }

    fn argon2(memory: u64, iterations: u64) -> KdfRequest {
        KdfRequest::Argon2d {
            memory_bytes: memory,
            iterations,
            parallelism: 1,
        }
    }

    #[test]
    fn what_cannot_be_run_is_told_by_the_request() {
        let limit = (u64::from(u32::MAX) + 1) * 1024; // 4 TiB
        assert!(KdfRequest::Aes { rounds: u64::MAX }.is_runnable());
        assert!(argon2(GIB, 3).is_runnable());
        assert!(argon2(limit - 1, 3).is_runnable());
        assert!(!argon2(limit, 3).is_runnable());
        assert!(!argon2(8 * TIB, 3).is_runnable());
        assert!(argon2(MIB, u64::from(u32::MAX)).is_runnable());
        assert!(!argon2(MIB, u64::from(u32::MAX) + 1).is_runnable());
        assert!(!argon2(MIB, 1 << 33).is_runnable());
        let id = KdfRequest::Argon2id {
            memory_bytes: 8 * TIB,
            iterations: 1,
            parallelism: 1,
        };
        assert!(!id.is_runnable());
    }

    #[test]
    fn is_runnable_agrees_with_what_keepass_cannot_run() {
        let limit = (u64::from(u32::MAX) + 1) * 1024;
        for memory in [
            0,
            KIB,
            GIB,
            limit - 1024,
            limit - 1,
            limit,
            limit + 1023,
            8 * TIB,
        ] {
            for iterations in [0, 1, u64::from(u32::MAX), u64::from(u32::MAX) + 1, 1 << 33] {
                let mut config = DatabaseConfig::default().kdf_config;
                if let KdfConfig::Argon2 {
                    iterations: i,
                    memory: m,
                    ..
                }
                | KdfConfig::Argon2id {
                    iterations: i,
                    memory: m,
                    ..
                } = &mut config
                {
                    *i = iterations;
                    *m = memory;
                } else {
                    panic!("the default is an Argon2 variant");
                }
                let request = KdfRequest::from_config(&config).unwrap();
                assert_eq!(
                    request.is_runnable(),
                    KdfLimits::unlimited().check(&config).is_ok(),
                    "{memory} bytes, {iterations} passes"
                );
            }
        }
    }
}
