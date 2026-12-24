//! The entries of the vault file, as the core sees them.
//!
//! Pattern: Repository – entries of the vault file: metadata as typed v5 rows (logged side), the value in a table that
//! never goes through the change log, in the same encrypted file; the core knows only this trait.

use async_trait::async_trait;
use fs_kernel_types::{Secret, SecretId, Utc};

use crate::door::AccessName;
use crate::meta::EntryMeta;
use crate::state::EntryState;

/// The repository could not do it. The text never holds a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RepoError {
    /// There is no such entry.
    NotFound,
    /// The file or the engine said no.
    Store(String),
    /// The sealed value does not belong to this row (another entry, or another version than the row says).
    Mismatch,
    /// The write counter of the entry is at the end of its range.
    VersionEnd,
    /// The value is forgotten (the delete is committed), but the write-ahead log could not be truncated afterwards: a retry of the Forget is not
    /// needed, only of the truncation (K-09 R2, advisor 3 K1).
    ForgottenLogOpen,
    /// A door name that is not in the one spelling a consent is stored under (upper case): nothing is written, because the read path
    /// refuses such a name and the entry would read as a damaged row.
    BadDoor,
}

impl std::fmt::Display for RepoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("entry not found"),
            Self::Store(m) => write!(f, "vault file: {m}"),
            Self::Mismatch => f.write_str("mismatch"),
            Self::VersionEnd => f.write_str("entry version exhausted"),
            Self::ForgottenLogOpen => f.write_str("forgotten, log not truncated"),
            Self::BadDoor => f.write_str("door name not canonical"),
        }
    }
}

impl std::error::Error for RepoError {}

/// The values are `Secret<Vec<u8>>`: opaque bytes.
pub type Value = Secret<Vec<u8>>;

/// Pattern: Repository – where entries live (typed metadata rows and the SEALED value apart, with the entry's version); the core never sees the store.
#[async_trait(?Send)]
pub trait EntryRepository {
    /// New entry with its first value, in one transaction.
    async fn insert(&self, meta: &EntryMeta, value: Value) -> Result<(), RepoError>;
    /// The metadata of one entry.
    async fn meta(&self, id: SecretId) -> Result<Option<EntryMeta>, RepoError>;
    /// All entries, newest last.
    async fn list(&self) -> Result<Vec<EntryMeta>, RepoError>;
    /// The current value, opened and compared with the row's id and version (`None` when forgotten or unknown).
    ///
    /// # Errors
    /// [`RepoError::Mismatch`] when the sealed value does not belong to this row.
    async fn value(&self, id: SecretId) -> Result<Option<Value>, RepoError>;
    /// The person's consent: `name` is added to the doors of the entry (once; a name already there changes nothing).
    async fn allow(&self, id: SecretId, name: &AccessName) -> Result<(), RepoError>;
    /// Only the state.
    async fn set_state(&self, id: SecretId, state: EntryState) -> Result<(), RepoError>;

    /// Note that the value was shown once (it is never shown again).
    async fn mark_shown(&self, id: SecretId) -> Result<(), RepoError>;
    /// The new value of a rotation, kept apart.
    async fn put_pending(&self, id: SecretId, value: Value) -> Result<(), RepoError>;
    /// Whether a new value waits.
    async fn has_pending(&self, id: SecretId) -> Result<bool, RepoError>;
    /// confirm: pending becomes the value, the version goes up by one, `rotated = at`, state `Active`: ONE
    /// transaction.
    async fn promote_pending(&self, id: SecretId, at: Utc) -> Result<(), RepoError>;
    /// cancel: the pending value is deleted, state `Active`: ONE transaction.
    async fn drop_pending(&self, id: SecretId) -> Result<(), RepoError>;
    /// forget: value and pending deleted, the meta stays as a `Forgotten` tombstone: ONE transaction.
    async fn wipe(&self, id: SecretId) -> Result<(), RepoError>;
}
