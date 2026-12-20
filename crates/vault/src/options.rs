//! What opening a database may cost, and what a file asks for.
//!
//! A database file says how expensive its key derivation is, how much data it decompresses to
//! and how deeply its groups are nested before anything proves the file is the user's. The
//! vault refuses files over a limit with a specific error instead of hanging or running out of
//! memory; a shell can show what the file asks for and open it again with a higher limit.
//! Everything here is plain numbers (`u32` and `u64`), so it crosses the FFI boundary as it is.

use std::fmt;

use crate::error::Result;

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

/// Which key-derivation limit a file is over, with the value of that limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KdfLimit {
    /// Argon2 memory above [`OpenOptions::max_kdf_memory_bytes`].
    Argon2Memory { max_bytes: u64 },
    /// Argon2 lanes above [`OpenOptions::max_kdf_parallelism`].
    Argon2Parallelism { max: u32 },
    /// Argon2 work (memory in KiB times iterations) above [`OpenOptions::max_kdf_work`].
    Argon2Work { max: u64 },
    /// AES-KDF rounds above [`OpenOptions::max_aes_rounds`].
    AesRounds { max: u64 },
}

impl KdfRequest {
    /// Whether the key derivation can be run at all, whatever the limits are. False for Argon2
    /// with 4 TiB of memory or more, or more than `u32::MAX` passes: such a database can never
    /// be opened, and [`Vault::open`](crate::Vault::open) says so with
    /// [`Error::UnsupportedKdf`](crate::Error) rather than with a limit that could be raised.
    /// Every AES-KDF request, and every Argon2 request below those numbers, is runnable (it may
    /// still be [too expensive](crate::Error) for the default options).
    pub fn is_runnable(&self) -> bool {
        kdbx::KdfRequest::from(*self).is_runnable()
    }
}

impl From<kdbx::KdfRequest> for KdfRequest {
    fn from(request: kdbx::KdfRequest) -> Self {
        match request {
            kdbx::KdfRequest::Aes { rounds } => Self::Aes { rounds },
            kdbx::KdfRequest::Argon2d {
                memory_bytes,
                iterations,
                parallelism,
            } => Self::Argon2d {
                memory_bytes,
                iterations,
                parallelism,
            },
            kdbx::KdfRequest::Argon2id {
                memory_bytes,
                iterations,
                parallelism,
            } => Self::Argon2id {
                memory_bytes,
                iterations,
                parallelism,
            },
        }
    }
}

impl From<KdfRequest> for kdbx::KdfRequest {
    fn from(request: KdfRequest) -> Self {
        match request {
            KdfRequest::Aes { rounds } => Self::Aes { rounds },
            KdfRequest::Argon2d {
                memory_bytes,
                iterations,
                parallelism,
            } => Self::Argon2d {
                memory_bytes,
                iterations,
                parallelism,
            },
            KdfRequest::Argon2id {
                memory_bytes,
                iterations,
                parallelism,
            } => Self::Argon2id {
                memory_bytes,
                iterations,
                parallelism,
            },
        }
    }
}

impl From<kdbx::KdfLimit> for KdfLimit {
    fn from(limit: kdbx::KdfLimit) -> Self {
        match limit {
            kdbx::KdfLimit::Argon2Memory { max_bytes } => Self::Argon2Memory { max_bytes },
            kdbx::KdfLimit::Argon2Parallelism { max } => Self::Argon2Parallelism { max },
            kdbx::KdfLimit::Argon2Work { max } => Self::Argon2Work { max },
            kdbx::KdfLimit::AesRounds { max } => Self::AesRounds { max },
        }
    }
}

impl From<KdfLimit> for kdbx::KdfLimit {
    fn from(limit: KdfLimit) -> Self {
        match limit {
            KdfLimit::Argon2Memory { max_bytes } => Self::Argon2Memory { max_bytes },
            KdfLimit::Argon2Parallelism { max } => Self::Argon2Parallelism { max },
            KdfLimit::Argon2Work { max } => Self::Argon2Work { max },
            KdfLimit::AesRounds { max } => Self::AesRounds { max },
        }
    }
}

impl fmt::Display for KdfRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        kdbx::KdfRequest::from(*self).fmt(f)
    }
}

impl fmt::Display for KdfLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        kdbx::KdfLimit::from(*self).fmt(f)
    }
}

/// How much a file may ask for when it is opened. Build it from [`OpenOptions::default`], which
/// is what [`Vault::open`](crate::Vault::open) uses, and raise what the user agrees to.
///
/// The vault remembers the options it was opened with and saves with them: the group-depth
/// limit also applies to saving, so a database opened with a raised depth can be saved again.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenOptions {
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
    /// serialises without complaint; [`Vault::save`](crate::Vault::save) then refuses to write
    /// it with [`Error::SaveVerification`](crate::Error) (whose `reason` is
    /// [`Error::TooLarge`](crate::Error)), because the file would not open again with these
    /// options. [`Vault::set_open_options`](crate::Vault::set_open_options) raises the limit of
    /// a vault that is already open, so that its changes can be saved.
    pub max_decompressed_bytes: u64,
    /// How deeply groups may be nested, the root group being level 1. Default 128.
    pub max_group_depth: u32,
}

impl Default for OpenOptions {
    fn default() -> Self {
        kdbx::OpenLimits::default().into()
    }
}

impl From<kdbx::OpenLimits> for OpenOptions {
    fn from(limits: kdbx::OpenLimits) -> Self {
        Self {
            max_kdf_memory_bytes: limits.max_kdf_memory_bytes,
            max_kdf_parallelism: limits.max_kdf_parallelism,
            max_kdf_work: limits.max_kdf_work,
            max_aes_rounds: limits.max_aes_rounds,
            max_decompressed_bytes: limits.max_decompressed_bytes,
            max_group_depth: limits.max_group_depth,
        }
    }
}

impl OpenOptions {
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
    /// shell does after the user agrees to what [`Error::KdfTooExpensive`](crate::Error) says.
    pub fn allowing_kdf(self, request: &KdfRequest) -> Self {
        kdbx::OpenLimits::from(&self)
            .allowing(&(*request).into())
            .into()
    }
}

impl From<&OpenOptions> for kdbx::OpenLimits {
    fn from(options: &OpenOptions) -> Self {
        kdbx::OpenLimits::default()
            .with_max_kdf_memory_bytes(options.max_kdf_memory_bytes)
            .with_max_kdf_parallelism(options.max_kdf_parallelism)
            .with_max_kdf_work(options.max_kdf_work)
            .with_max_aes_rounds(options.max_aes_rounds)
            .with_max_decompressed_bytes(options.max_decompressed_bytes)
            .with_max_group_depth(options.max_group_depth)
    }
}

/// What the database in `data` asks for in key derivation, read from its header. No credentials
/// are needed and nothing is derived, so it is instant whatever the file asks for. Nothing is
/// verified: a damaged header gives [`Error::InvalidFile`](crate::Error) or whatever it says.
///
/// A request that cannot be run at all is returned like any other (see
/// [`KdfRequest::is_runnable`]), so that a shell can show it.
pub fn kdf_request(data: &[u8]) -> Result<KdfRequest> {
    Ok(kdbx::kdf_request(data)?.into())
}

/// [`kdf_request`] for the file at `path`: reads the file (a failure is [`Error::Io`](crate::Error)).
pub fn kdf_request_of_file(path: impl AsRef<std::path::Path>) -> Result<KdfRequest> {
    let path = path.as_ref();
    let data = std::fs::read(path).map_err(|source| crate::error::Error::Io {
        path: path.to_path_buf(),
        source,
    })?;
    kdf_request(&data)
}
