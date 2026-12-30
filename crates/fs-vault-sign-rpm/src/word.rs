//! Pattern: Adapter – [`VaultWord`], the vault word `sign` as the [`HeaderSigner`] of the format package: the format side hands over
//! the header bytes it wants signed, the vault signs them, the armored answer becomes the ONE binary signature packet it inserts.
//!
//! # Guarantees
//! 1. The key never enters this crate: only the vault word sees it; this side holds the signer, the entry and the fixed purpose.
//! 2. The signature carries the vault's clock and the notation of the purpose `package`; the type is binary document, never text.
//! 3. A refusal of the vault passes through the format side unchanged ([`SignRpmRefused::Vault`]).

use std::cell::OnceCell;
use std::fmt;
use std::io::Cursor;

use fs_format_rpm::HeaderSigner;
use fs_vault_sign::{EntryRef, SigningKeySource, VaultSigner};
use pgp::composed::{Deserializable, DetachedSignature};
use pgp::ser::Serialize;

use crate::{PURPOSE, SignRpmRefused};

/// The vault word `sign` for one entry and the purpose `package`.
pub(crate) struct VaultWord<'a, S> {
    signer: &'a VaultSigner<S>,
    entry: &'a EntryRef,
    fingerprint: OnceCell<String>,
}

impl<'a, S: SigningKeySource> VaultWord<'a, S> {
    pub(crate) const fn new(signer: &'a VaultSigner<S>, entry: &'a EntryRef) -> Self {
        Self {
            signer,
            entry,
            fingerprint: OnceCell::new(),
        }
    }

    /// The fingerprint of the primary key of the signer, once the vault signed.
    pub(crate) fn into_fingerprint(self) -> Option<String> {
        self.fingerprint.into_inner()
    }
}

/// The binary packet of one armored detached signature (`None` when the text is not exactly that).
fn dearmored(armored: &str) -> Option<Vec<u8>> {
    let (signature, _) = DetachedSignature::from_armor_single(Cursor::new(armored)).ok()?;
    signature.to_bytes().ok()
}

impl<S: SigningKeySource> HeaderSigner for VaultWord<'_, S> {
    type Failure = SignRpmRefused;

    fn sign(&self, region: &[u8]) -> Result<Vec<u8>, SignRpmRefused> {
        let signature = self
            .signer
            .sign(self.entry, PURPOSE, region.to_vec())
            .map_err(SignRpmRefused::Vault)?;
        let packet = dearmored(signature.armored()).ok_or(SignRpmRefused::SignatureUnusable)?;
        let _ = self.fingerprint.set(signature.fingerprint().to_owned());
        Ok(packet)
    }
}

impl<S> fmt::Debug for VaultWord<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultWord")
            .field("purpose", &PURPOSE)
            .finish_non_exhaustive()
    }
}
