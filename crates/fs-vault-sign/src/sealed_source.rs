//! Pattern: Adapter – [`SealedKeySource`], the two ports of the signer over the sealed entries of the vault: the key is sealed with
//! the age envelope to the entry's OWN key, and that entry key is wrapped to the vault identity, both bound to the entry and its
//! write (the same two layers as every value of the vault, `SECRET-PATH.md` step 4). The rows themselves sit behind the narrow port
//! [`SigningKeyShelf`] (the store of the vault service when it moves onto the core line; a map in the tests).
//!
//! # Guarantees
//! 1. Without the open vault identity nothing is opened and nothing is sealed (`vault-locked`): the vault fails closed.
//! 2. A wrapped key or a value of another entry or write, a damaged byte and a value that is not a signing key give ONE answer
//!    (`entry-unsealable`).
//! 3. The opened value lives only in a wiping [`fs_vault_envelope::Secret`] until it is the operator's key; locking drops the identity.

use std::fmt;

use fs_core_value::ObjectId;
use fs_operator_signature_sign::SigningKey;
use fs_vault_envelope::{
    AgeEnvelope, EntryKey, EntryVersion, Sealed, ValueEnvelope, VaultIdentity, WrappedKey,
};

use crate::{EntryRef, KeyLabel, KeyMaterial, SigningKeySource, SigningKeyStore, SourceRefused};

/// The two sealed parts of one entry: the wrapped entry key and the value sealed to it. Public bytes (ciphertext).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedRow {
    /// The entry key, sealed to the vault identity.
    pub wrapped: WrappedKey,
    /// The key material, sealed to the entry key.
    pub sealed: Sealed,
}

/// A new signing-key entry for the store: the entry, what is known without the value, and the sealed parts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShelfRow {
    /// The entry and its first write.
    pub entry: EntryRef,
    /// The name the owner gave the key (clear text in the store).
    pub label: KeyLabel,
    /// The fingerprint of the primary key (public, clear text in the store).
    pub fingerprint: String,
    /// The sealed parts.
    pub row: SealedRow,
}

/// Why the store refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShelfRefused;

impl fmt::Display for ShelfRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("store-refused")
    }
}

impl std::error::Error for ShelfRefused {}

/// The rows of the signing-key entries (the store makes the ids: whoever creates objects makes their id).
pub trait SigningKeyShelf: Send + Sync {
    /// A fresh id for a new entry.
    ///
    /// # Errors
    /// [`ShelfRefused`] when no id can be made.
    fn new_id(&self) -> Result<ObjectId, ShelfRefused>;

    /// Stores a new entry.
    ///
    /// # Errors
    /// [`ShelfRefused`] when the row is not stored.
    fn put(&self, row: ShelfRow) -> Result<(), ShelfRefused>;

    /// The sealed parts of `entry` at its write; `None` when there is no such signing-key entry.
    fn get(&self, entry: &EntryRef) -> Option<SealedRow>;
}

/// The signing keys of the vault, sealed in its entries.
pub struct SealedKeySource<H> {
    shelf: H,
    root: Option<VaultIdentity>,
}

impl<H: SigningKeyShelf> SealedKeySource<H> {
    /// The source over `shelf` of an OPEN vault: `root` is its unsealed identity.
    #[must_use]
    pub const fn open(shelf: H, root: VaultIdentity) -> Self {
        Self {
            shelf,
            root: Some(root),
        }
    }

    /// The source over `shelf` of a locked vault: every call answers `vault-locked`.
    #[must_use]
    pub const fn locked(shelf: H) -> Self {
        Self { shelf, root: None }
    }

    /// Locks the vault: the identity is dropped (age wipes it).
    pub fn lock(&mut self) {
        self.root = None;
    }

    /// The store of the rows.
    #[must_use]
    pub const fn shelf(&self) -> &H {
        &self.shelf
    }

    fn root(&self) -> Result<&VaultIdentity, SourceRefused> {
        self.root.as_ref().ok_or(SourceRefused::Locked)
    }
}

impl<H: SigningKeyShelf> SigningKeySource for SealedKeySource<H> {
    fn open_key(&self, entry: &EntryRef) -> Result<SigningKey, SourceRefused> {
        let root = self.root()?;
        let row = self.shelf.get(entry).ok_or(SourceRefused::Missing)?;
        let bind = entry.binding();
        let entry_key = EntryKey::unwrap(&AgeEnvelope, bind, &row.wrapped, root)
            .map_err(|_| SourceRefused::Unsealable)?;
        let value = AgeEnvelope
            .open(bind, &row.sealed, entry_key.identity())
            .map_err(|_| SourceRefused::Unsealable)?;
        let material = KeyMaterial::from_opened(value).ok_or(SourceRefused::Unsealable)?;
        Ok(material.signing_key())
    }
}

impl<H: SigningKeyShelf> SigningKeyStore for SealedKeySource<H> {
    fn seal_key(
        &self,
        material: &KeyMaterial,
        label: &KeyLabel,
        fingerprint: &str,
    ) -> Result<EntryRef, SourceRefused> {
        let root = self.root()?;
        let id = self
            .shelf
            .new_id()
            .map_err(|_| SourceRefused::StoreRefused)?;
        let entry = EntryRef::new(id, EntryVersion::new(1));
        let bind = entry.binding();
        let entry_key = EntryKey::generate();
        let sealed = AgeEnvelope
            .seal(bind, material.value(), &[entry_key.recipient()])
            .map_err(|_| SourceRefused::StoreRefused)?;
        let wrapped = entry_key
            .wrap(&AgeEnvelope, bind, &root.to_recipient())
            .map_err(|_| SourceRefused::StoreRefused)?;
        self.shelf
            .put(ShelfRow {
                entry,
                label: label.clone(),
                fingerprint: fingerprint.to_owned(),
                row: SealedRow { wrapped, sealed },
            })
            .map_err(|_| SourceRefused::StoreRefused)?;
        Ok(entry)
    }
}

impl<H> fmt::Debug for SealedKeySource<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedKeySource")
            .field("open", &self.root.is_some())
            .finish_non_exhaustive()
    }
}
