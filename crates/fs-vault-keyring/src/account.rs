//! The account of the OS keyring and why a key source failed.
//!
//! Pattern: Value Object – `KeyAccount` names the entry of the OS keyring (the service and the person); `SourceError` is the one list of
//! reasons a key source gives (unavailable, a key is already stored, a stored key is malformed).

/// Which key: one entry per person and device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyAccount {
    /// The service name, `net.freesynergy.vault`.
    pub service: String,
    /// The IRI of the person.
    pub user: String,
}

/// The keyring service name under which the vault keeps the key of its FILE.
pub const FILE_KEY_SERVICE: &str = "net.freesynergy.vault";
/// The keyring service name under which the keyring WAY keeps the vault's identity: a second entry, never the one of the file key (review M3.2).
pub const IDENTITY_SERVICE: &str = "net.freesynergy.vault.identity";

impl KeyAccount {
    /// The account of a person.
    #[must_use]
    pub fn of(person_iri: &str) -> Self {
        Self {
            service: FILE_KEY_SERVICE.to_owned(),
            user: person_iri.to_owned(),
        }
    }

    /// The account of the SAME person for the identity of the keyring way: always [`IDENTITY_SERVICE`], whatever service this one names.
    /// `None` when this account already names that service (the two secrets would share one entry again).
    #[must_use]
    pub fn identity(&self) -> Option<Self> {
        (self.service != IDENTITY_SERVICE).then(|| Self {
            service: IDENTITY_SERVICE.to_owned(),
            user: self.user.clone(),
        })
    }
}

/// A source could not give or store the key. Never `None` for "locked": that is `Unavailable`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceError {
    /// The store is unreachable or locked.
    Unavailable(String),
    /// `create` found a key already stored (never overwritten).
    AlreadyStored,
    /// The stored bytes are not a key.
    Malformed,
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(m) => write!(f, "key source unavailable: {m}"),
            Self::AlreadyStored => f.write_str("a key is already stored"),
            Self::Malformed => f.write_str("stored key is malformed"),
        }
    }
}

impl std::error::Error for SourceError {}
