//! What opening a database may cost, and what a file asks for.
//!
//! A database file says how expensive its key derivation is, how much data it decompresses to
//! and how deeply its groups are nested before anything proves the file is the user's. The
//! vault refuses files over a limit with a specific error instead of hanging or running out of
//! memory; a shell can show what the file asks for and open it again with a higher limit.
//! Everything here is plain numbers (`u32` and `u64`), so it crosses the FFI boundary as it is.

use crate::error::Result;

/// The types are `kdbx`'s own, plain ones; `OpenOptions` is what `kdbx` calls `OpenLimits`.
pub use kdbx::{KdfLimit, KdfRequest, OpenLimits as OpenOptions};

/// What the database in `data` asks for in key derivation, read from its header. No credentials
/// are needed and nothing is derived, so it is instant whatever the file asks for. Nothing is
/// verified: a damaged header gives [`Error::InvalidFile`](crate::Error) or whatever it says.
///
/// A request that cannot be run at all is returned like any other (see
/// [`KdfRequest::is_runnable`]), so that a shell can show it.
pub fn kdf_request(data: &[u8]) -> Result<KdfRequest> {
    Ok(kdbx::kdf_request(data)?)
}

/// [`kdf_request`] for the file at `path`: reads the file (a failure, or a path that is not a
/// regular file, is [`Error::Io`](crate::Error)).
pub fn kdf_request_of_file(path: impl AsRef<std::path::Path>) -> Result<KdfRequest> {
    kdf_request(&crate::save::read_regular_file(path.as_ref())?)
}
