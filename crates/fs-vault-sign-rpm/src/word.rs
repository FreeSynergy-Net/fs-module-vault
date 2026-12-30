//! Pattern: Adapter – [`VaultWord`], the foreign rpm crate's `Signing` trait over the vault word `sign`: the crate hands over the
//! bytes it wants signed (the main header of the package), the vault signs them, the armored answer becomes the binary signature
//! packet the crate inserts.
//!
//! # Guarantees
//! 1. The key never enters this crate: only the vault word sees it; this side holds the signer, the entry and the purpose.
//! 2. The time the rpm crate offers is ignored: the signature carries the vault's clock.
//! 3. A refusal of the vault travels through the crate's error unchanged (boxed [`SignRpmRefused`]) and comes back as itself.

use std::cell::OnceCell;
use std::fmt;
use std::fmt::Write as _;
use std::io::{self, Cursor};

use fs_vault_sign::{EntryRef, SigningKeySource, VaultSigner};
use pgp::composed::{Deserializable, DetachedSignature};
use pgp::ser::Serialize;
use rpm::Timestamp;
use rpm::signature::Signing;
use sha2::{Digest, Sha256};

use crate::SignRpmRefused;

/// The vault word `sign` for one entry and one purpose, as the rpm crate's signer.
pub(crate) struct VaultWord<'a, S> {
    signer: &'a VaultSigner<S>,
    entry: &'a EntryRef,
    purpose: &'a str,
    made: OnceCell<(String, String)>,
}

impl<'a, S: SigningKeySource> VaultWord<'a, S> {
    pub(crate) const fn new(
        signer: &'a VaultSigner<S>,
        entry: &'a EntryRef,
        purpose: &'a str,
    ) -> Self {
        Self {
            signer,
            entry,
            purpose,
            made: OnceCell::new(),
        }
    }

    /// The fingerprint of the primary key and the SHA-256 of the signed bytes, once the vault signed.
    pub(crate) fn into_made(self) -> Option<(String, String)> {
        self.made.into_inner()
    }
}

/// The binary packet of one armored detached signature (`None` when the text is not exactly that).
fn dearmored(armored: &str) -> Option<Vec<u8>> {
    let (signature, _) = DetachedSignature::from_armor_single(Cursor::new(armored)).ok()?;
    signature.to_bytes().ok()
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

fn boxed(refused: SignRpmRefused) -> rpm::Error {
    rpm::Error::SignError(Box::new(refused))
}

impl<S: SigningKeySource> Signing for VaultWord<'_, S> {
    type Signature = Vec<u8>;

    fn sign(&self, mut data: impl io::Read, _offered: Timestamp) -> Result<Vec<u8>, rpm::Error> {
        let mut bytes = Vec::new();
        data.read_to_end(&mut bytes)?;
        let digest = sha256_hex(&bytes);
        let signature = self
            .signer
            .sign(self.entry, self.purpose, bytes)
            .map_err(|refused| boxed(SignRpmRefused::Vault(refused)))?;
        let packet = dearmored(signature.armored())
            .ok_or_else(|| boxed(SignRpmRefused::SignatureUnusable))?;
        let _ = self.made.set((signature.fingerprint().to_owned(), digest));
        Ok(packet)
    }
}

impl<S> fmt::Debug for VaultWord<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultWord")
            .field("purpose", &self.purpose)
            .finish_non_exhaustive()
    }
}

/// The refusal inside an error of the rpm crate: the vault's own when it travelled through, else `otherwise`.
pub(crate) fn refusal_of(error: rpm::Error, otherwise: SignRpmRefused) -> SignRpmRefused {
    match error {
        rpm::Error::SignError(inner) => inner
            .downcast::<SignRpmRefused>()
            .map_or(otherwise, |refused| *refused),
        _ => otherwise,
    }
}
