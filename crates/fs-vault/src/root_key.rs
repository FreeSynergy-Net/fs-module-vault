//! Where the key of the vault file comes from.
//!
//! Pattern: Strategy – where the key of the vault file comes from (OS keyring, later passphrase or hardware); the
//! vault knows only this trait. Blocking by contract: the caller runs it before the runtime or on `spawn_blocking`.

use fs_objects::{Cipher, EncryptionKey, KeyProvider};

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

/// Pattern: Value object with RAII wipe – wraps `fs_objects::EncryptionKey` (AES-256-GCM, 32 bytes); no `Clone`.
pub struct RootKey(EncryptionKey);

impl std::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RootKey(<redacted>)")
    }
}

impl RootKey {
    /// Take 32 bytes (moved in, wiped on drop).
    ///
    /// # Errors
    /// `Malformed` when the length is not 32.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, SourceError> {
        EncryptionKey::new(Cipher::Aes256Gcm, bytes)
            .map(Self)
            .map_err(|_| SourceError::Malformed)
    }

    /// 32 fresh bytes from the OS.
    ///
    /// # Errors
    /// `Unavailable` when the OS gives no randomness.
    pub fn random() -> Result<Self, SourceError> {
        let mut b = vec![0_u8; 32];
        getrandom::fill(&mut b).map_err(|_| SourceError::Unavailable("no OS randomness".into()))?;
        Self::from_bytes(b)
    }

    /// The raw bytes, for a source that stores them.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }
}

/// Pattern: Strategy – where the key of the vault file comes from (OS keyring, memory in tests, later passphrase or hardware).
pub trait RootKeySource: Send + Sync {
    /// "os-keyring", "memory".
    fn name(&self) -> &'static str;
    /// The stored key, `None` when there is none yet. An unreachable or locked store is an ERROR, never `None`.
    ///
    /// # Errors
    /// [`SourceError`].
    fn fetch(&self, account: &KeyAccount) -> Result<Option<RootKey>, SourceError>;
    /// Make 32 random bytes, store them, return them; refuses when a key is already stored (never overwrites).
    ///
    /// # Errors
    /// `AlreadyStored` or the source's error.
    fn create(&self, account: &KeyAccount) -> Result<RootKey, SourceError>;
}

/// Pattern: Adapter – a `RootKey` held by the core, offered to fs-objects as its `KeyProvider` for the one vault file.
pub struct VaultFileKey(RootKey);

impl VaultFileKey {
    /// Take the key over.
    #[must_use]
    pub fn new(key: RootKey) -> Self {
        Self(key)
    }
}

impl std::fmt::Debug for VaultFileKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultFileKey(<redacted>)")
    }
}

impl KeyProvider for VaultFileKey {
    fn key_for(&self, _store_name: &str) -> fs_objects::Result<EncryptionKey> {
        EncryptionKey::new(Cipher::Aes256Gcm, self.0.expose().to_vec())
    }
}
