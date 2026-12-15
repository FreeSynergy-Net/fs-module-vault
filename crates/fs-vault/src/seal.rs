//! The vault's own seal: the age identity and the envelope that seals and opens one value.
//!
//! Pattern: Adapter – `ValueSeal` puts the `ValueEnvelope` (age v1, `fs-vault-envelope`) behind the repository; the
//! repository tells it "seal this under this binding" and gets a yes or a refusal, it never looks inside.
//!
//! Interim home of the identity (honest limit): the table `vault_identity` of the vault file. It is inside the outer
//! encryption, but next to the ciphertext, so it does NOT help against a fault of the outer layer (RISK-vault M3a) and
//! it does not help against someone who can read the opened file. It does catch a value moved or put under another
//! version (M3b). The key source of V4 (`Unsealer`) takes the identity out of the file.

use std::fmt;

use fs_objects::v5::Store;
use fs_objects::v5::codec::{get_text, text};
use fs_types::Secret;
use fs_vault_envelope::{
    AgeEnvelope, Binding, Recipient, Refusal as EnvelopeRefusal, Sealed, ValueEnvelope,
    VaultIdentity,
};

use crate::open::OpenError;
use crate::repository::{RepoError, Value};

const SLOT: &str = "value-seal";

/// The identity of this vault file and the envelope that uses it. Never prints a key.
pub struct ValueSeal {
    identity: VaultIdentity,
    recipient: Recipient,
    envelope: AgeEnvelope,
}

impl fmt::Debug for ValueSeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ValueSeal(<hidden>)")
    }
}

impl ValueSeal {
    fn new(identity: VaultIdentity) -> Self {
        Self {
            recipient: identity.to_recipient(),
            identity,
            envelope: AgeEnvelope,
        }
    }

    /// Seal `value` for the vault itself under `bind`.
    ///
    /// # Errors
    /// `Store` with a fixed text when the envelope refuses.
    pub(crate) fn seal(&self, bind: Binding, value: &Value) -> Result<Sealed, RepoError> {
        self.envelope
            .seal(bind, value, std::slice::from_ref(&self.recipient))
            .map_err(|_| RepoError::Store("seal refused".into()))
    }

    /// Open `sealed` and check it is `bind`.
    ///
    /// # Errors
    /// `Mismatch` for a value of another entry or another version; `Store` (no detail) for anything else.
    pub(crate) fn open(&self, bind: Binding, sealed: &Sealed) -> Result<Value, RepoError> {
        self.envelope
            .open(bind, sealed, &self.identity)
            .map_err(|r| match r {
                EnvelopeRefusal::Mismatch => RepoError::Mismatch,
                _ => RepoError::Store("open refused".into()),
            })
    }

    /// The seal of any registered store, for tests that open a file without the outer encryption (feature `testing`).
    ///
    /// # Errors
    /// [`OpenError`].
    #[cfg(any(test, feature = "testing"))]
    pub async fn of_store(store: &Store) -> Result<Self, OpenError> {
        Self::load_or_make(store).await
    }

    /// The identity of the file: the stored one, or a new one when the file has none yet (only a fresh table is empty).
    pub(crate) async fn load_or_make(store: &Store) -> Result<Self, OpenError> {
        let bad = |e: &dyn fmt::Display| OpenError::Store(e.to_string());
        let rows = store
            .read()
            .await
            .query(
                "SELECT secret FROM vault_identity WHERE slot = ?",
                vec![text(SLOT)],
            )
            .await
            .map_err(|e| bad(&e))?;
        if let Some(r) = rows.first() {
            let t = Secret::new(get_text(r, 0).map_err(|e| bad(&e))?);
            return VaultIdentity::parse(&t)
                .map(Self::new)
                .ok_or_else(|| OpenError::Store("damaged identity".into()));
        }
        let identity = VaultIdentity::generate();
        let secret = identity.to_secret_text();
        let c = store.begin().await.map_err(|e| bad(&e))?;
        let r = c
            .exec(
                "INSERT INTO vault_identity (slot, secret) VALUES (?,?)",
                vec![text(SLOT), text(secret.expose_secret())],
            )
            .await
            .map(|_| ());
        c.finish(r).await.map_err(|e| bad(&e))?;
        Ok(Self::new(identity))
    }
}
