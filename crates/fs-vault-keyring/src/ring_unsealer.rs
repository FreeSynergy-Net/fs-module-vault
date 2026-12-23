//! `OsKeyringUnsealer`: the vault identity kept in the keyring of the system. Convenient, no lock.
//!
//! Pattern: Adapter – `Unsealer` over `OsKeyring`. It proves nothing: whoever runs as this OS user opens it, so the
//! profile logic never offers the capability "lock" under it. The sealed form is only a marker; the identity itself
//! stays in the keyring entry (never overwritten).

use fs_kernel_registry::Keyed;
use fs_kernel_types::Secret;
use fs_vault::KeyAccount;
use fs_vault::root_key::SourceError;
use fs_vault_envelope::VaultIdentity;

use crate::keyring::OsKeyring;
use fs_vault_envelope::Ask;
use fs_vault_envelope::{Proof, SealedIdentity, UnsealRefusal, Unsealer};

/// Key of this way in the registry.
pub const KEY: &str = "os-keyring";
/// What the marker says, so a sealed form of this way cannot be mistaken for age bytes.
const MARKER: &[u8] = b"fs-vault:os-keyring";

/// The keyring way: nobody is asked.
pub struct OsKeyringUnsealer {
    ring: OsKeyring,
    account: KeyAccount,
}

impl OsKeyringUnsealer {
    /// The identity of `account` lives in `ring`.
    ///
    /// The identity has its OWN keyring entry ([`KeyAccount::identity`]): the file key of the vault (the keyring KEY SOURCE) lives under
    /// the file-key service name, and one entry for both made the first open refuse (review M3.2). `None` when `account` already names the
    /// identity's service: such an account is refused, never shared.
    #[must_use]
    pub fn new(ring: OsKeyring, account: &KeyAccount) -> Option<Self> {
        Some(Self {
            ring,
            account: account.identity()?,
        })
    }
}

impl Keyed for OsKeyringUnsealer {
    fn key(&self) -> &str {
        KEY
    }
}

fn refusal(e: &SourceError) -> UnsealRefusal {
    match e {
        SourceError::Unavailable(_) => UnsealRefusal::Unavailable,
        SourceError::AlreadyStored | SourceError::Malformed => UnsealRefusal::Refused,
    }
}

impl Unsealer for OsKeyringUnsealer {
    fn proves(&self) -> Proof {
        Proof::Nothing
    }

    fn seal(
        &self,
        identity: &VaultIdentity,
        _ask: &dyn Ask,
    ) -> Result<SealedIdentity, UnsealRefusal> {
        let text = identity.to_secret_text();
        let bytes = Secret::new(text.expose_secret().as_bytes().to_vec());
        self.ring
            .put_bytes(&self.account, &bytes)
            .map_err(|e| refusal(&e))?;
        Ok(SealedIdentity::from_bytes(MARKER.to_vec()))
    }

    fn unseal(
        &self,
        sealed: &SealedIdentity,
        _ask: &dyn Ask,
    ) -> Result<VaultIdentity, UnsealRefusal> {
        if sealed.as_bytes() != MARKER {
            return Err(UnsealRefusal::Refused);
        }
        let bytes = self
            .ring
            .get_bytes(&self.account)
            .map_err(|e| refusal(&e))?
            .ok_or(UnsealRefusal::Refused)?;
        let text =
            String::from_utf8(bytes.expose_secret().clone()).map_err(|_| UnsealRefusal::Refused)?;
        VaultIdentity::parse(&Secret::new(text)).ok_or(UnsealRefusal::Refused)
    }
}
