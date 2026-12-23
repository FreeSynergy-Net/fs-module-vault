//! `EntryKey` and `WrappedKey`: the own data key of one entry, and that key sealed to the vault's root key.
//!
//! Pattern: Envelope Encryption (key wrapping) – a value is sealed to its entry's own recipient; the entry's secret
//! key is stored only wrapped (age-sealed to the root recipient, bound to the same entry and write). Erasing the
//! wrapped key erases the entry (K-09). No own cipher: both layers are the age envelope.

use std::fmt;

use fs_kernel_types::Secret;

use crate::keys::{Recipient, VaultIdentity};
use crate::{Binding, Refusal, Sealed, ValueEnvelope};

/// The age key of ONE entry. Wiped on drop (age wipes the identity); never printed; never stored in the clear.
pub struct EntryKey(VaultIdentity);

/// An [`EntryKey`] sealed to the root recipient and bound to one entry and one write. Not secret: the bytes a row stores.
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedKey(Sealed);

impl EntryKey {
    /// A fresh random key for one write of one entry.
    #[must_use]
    pub fn generate() -> Self {
        Self(VaultIdentity::generate())
    }

    /// The public half: what the value is sealed to.
    #[must_use]
    pub fn recipient(&self) -> Recipient {
        self.0.to_recipient()
    }

    /// The private half, to open the value sealed to [`EntryKey::recipient`].
    #[must_use]
    pub const fn identity(&self) -> &VaultIdentity {
        &self.0
    }

    /// Seal this key to `root`, bound to `bind` (the entry and its write).
    ///
    /// # Errors
    /// The refusals of [`ValueEnvelope::seal`].
    pub fn wrap(
        &self,
        envelope: &dyn ValueEnvelope,
        bind: Binding,
        root: &Recipient,
    ) -> Result<WrappedKey, Refusal> {
        let text = self.0.to_secret_text();
        let bytes = Secret::new(text.expose_secret().as_bytes().to_vec());
        envelope
            .seal(bind, &bytes, std::slice::from_ref(root))
            .map(WrappedKey)
    }

    /// Open a wrapped key with the root identity; it must belong to `bind`.
    ///
    /// # Errors
    /// [`Refusal::Mismatch`] for the wrapped key of another entry or write; [`Refusal::Refused`], without detail, for a
    /// wrong root identity, damaged bytes or content that is not a key.
    pub fn unwrap(
        envelope: &dyn ValueEnvelope,
        bind: Binding,
        wrapped: &WrappedKey,
        root: &VaultIdentity,
    ) -> Result<Self, Refusal> {
        let plain = envelope.open(bind, &wrapped.0, root)?;
        let text = std::str::from_utf8(plain.expose_secret()).map_err(|_| Refusal::Refused)?;
        VaultIdentity::parse(&Secret::new(text.to_owned()))
            .map(Self)
            .ok_or(Refusal::Refused)
    }
}

impl WrappedKey {
    /// Wrap bytes read from a row (the edge of the store); nothing is checked until `unwrap`.
    #[must_use]
    pub const fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(Sealed::from_bytes(bytes))
    }

    /// The bytes to store.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for EntryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EntryKey(<hidden>)")
    }
}

impl fmt::Debug for WrappedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WrappedKey({} bytes)", self.0.as_bytes().len())
    }
}
