//! `ValueSeal` with an own key for every value (K-09): the seal and open of one entry's value. A child of `seal.rs`, which keeps the identity.
//!
//! Pattern: Envelope Encryption (key wrapping) over the age envelope; no own cipher.

use fs_vault_envelope::{
    Binding, EntryKey, Refusal as EnvelopeRefusal, Sealed, ValueEnvelope, WrappedKey,
};

use super::ValueSeal;
use crate::repository::{RepoError, Value};

impl ValueSeal {
    /// Seal `value` under its OWN key (K-09): a fresh [`EntryKey`] per write; the value is sealed to the entry's recipient, the entry's secret key is
    /// wrapped to the vault identity and bound to the same entry and write. Forgetting the entry then destroys the wrapped key.
    ///
    /// # Errors
    /// `Store` with a fixed text when the envelope refuses.
    pub(crate) fn seal_entry(
        &self,
        bind: Binding,
        value: &Value,
    ) -> Result<(Sealed, WrappedKey), RepoError> {
        let key = EntryKey::generate();
        let sealed = self
            .envelope
            .seal(bind, value, &[key.recipient()])
            .map_err(|_| RepoError::Store("seal refused".into()))?;
        let wrapped = key
            .wrap(&self.envelope, bind, &self.recipient)
            .map_err(|_| RepoError::Store("seal refused".into()))?;
        Ok((sealed, wrapped))
    }

    /// Open a value of an entry with its wrapped key. A row WITHOUT one is refused: the pass after the unseal (`reseal_legacy`, which opens a legacy
    /// row with [`ValueSeal::open`] itself) leaves none, and the reader keeps no second format (advisors 3 + 4, K1).
    ///
    /// # Errors
    /// `Mismatch` for a value or key of another entry or version; `Store` (no detail) for anything else, also a missing wrapped key.
    pub(crate) fn open_entry(
        &self,
        bind: Binding,
        sealed: &Sealed,
        wrapped: Option<&WrappedKey>,
    ) -> Result<Value, RepoError> {
        let wrapped = wrapped.ok_or_else(|| RepoError::Store("open refused".into()))?;
        let key =
            EntryKey::unwrap(&self.envelope, bind, wrapped, &self.identity).map_err(
                |r| match r {
                    EnvelopeRefusal::Mismatch => RepoError::Mismatch,
                    _ => RepoError::Store("open refused".into()),
                },
            )?;
        self.envelope
            .open(bind, sealed, key.identity())
            .map_err(|r| match r {
                EnvelopeRefusal::Mismatch => RepoError::Mismatch,
                _ => RepoError::Store("open refused".into()),
            })
    }

    /// Wrap the key of an entry's value to the identity of `new` instead of this one (R5, the rotation of the identity): the key is opened with this
    /// identity, bound to `bind`, and sealed again to `new`'s recipient under the SAME binding. The value itself is untouched (it is sealed to the entry key).
    ///
    /// # Errors
    /// `Mismatch` for a wrapped key of another entry or version; `Store` (no detail) for anything else.
    pub(crate) fn rewrap_key(
        &self,
        new: &Self,
        bind: Binding,
        wrapped: &WrappedKey,
    ) -> Result<WrappedKey, RepoError> {
        let key =
            EntryKey::unwrap(&self.envelope, bind, wrapped, &self.identity).map_err(
                |r| match r {
                    EnvelopeRefusal::Mismatch => RepoError::Mismatch,
                    _ => RepoError::Store("open refused".into()),
                },
            )?;
        key.wrap(&new.envelope, bind, &new.recipient)
            .map_err(|_| RepoError::Store("seal refused".into()))
    }
}
