//! Pattern: Facade – [`VaultSigner`], the word `sign` of the vault: the purpose and the bound of the data, the vault's clock, the key
//! of one sealed entry, the signing operator, one audit record.
//!
//! # Guarantees
//! 1. Order: the purpose, the size and the hourly bound are checked BEFORE the key is opened; the key is opened for one call and
//!    dropped (wiped) right after the operator answered.
//! 2. The creation time is the vault clock's now; the caller has no way to set it.
//! 3. A signature leaves only after its audit record is written; a call that made no signature gives its place of the hour back (a
//!    signature whose record failed keeps its place: it was made).

use std::fmt;
use std::fmt::Write;
use std::sync::Arc;

use fs_core_operators::{Operator, Outcome};
use fs_operator_signature_sign::{DetachedSignature, OpenPgpSign, OpenPgpSignText, SignClaim};
use sha2::{Digest, Sha256};

use crate::{EntryRef, SignAudit, SignRecord, SignRefused, SigningKeySource, SigningPurposes};
use fs_vault_envelope::{Clock, WindowBound};

/// The signer of the vault over a source of sealed signing keys `S`.
pub struct VaultSigner<S> {
    pub(crate) source: S,
    pub(crate) clock: Arc<dyn Clock>,
    audit: Arc<dyn SignAudit>,
    pub(crate) purposes: SigningPurposes,
    bound: WindowBound,
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

impl<S: SigningKeySource> VaultSigner<S> {
    /// The signer over `source`, with the vault's `clock`, its `audit` and the `purposes` data.
    #[must_use]
    pub fn new(
        source: S,
        clock: Arc<dyn Clock>,
        audit: Arc<dyn SignAudit>,
        purposes: SigningPurposes,
    ) -> Self {
        Self {
            source,
            clock,
            audit,
            purposes,
            bound: WindowBound::new(3600),
        }
    }

    /// The source of the keys.
    #[must_use]
    pub const fn source(&self) -> &S {
        &self.source
    }

    /// The source of the keys, to change (to lock the vault, for example).
    pub const fn source_mut(&mut self) -> &mut S {
        &mut self.source
    }

    /// The word `sign`: the key of `entry` signs `data` for `purpose` at the vault's time. The answer is the armored detached
    /// signature with the fingerprint of the primary key of the signer.
    ///
    /// # Errors
    /// [`SignRefused`]: `purpose-unknown`, `data-too-large`, `rate-limited` (before any key is opened); `vault-locked`,
    /// `entry-missing`, `entry-unsealable` (the entry); the operator's code (for example `key-unusable`, `key-locked`);
    /// `audit-refused` (the signature was made and is NOT handed out).
    pub fn sign(
        &self,
        entry: &EntryRef,
        purpose: &str,
        data: Vec<u8>,
    ) -> Result<DetachedSignature, SignRefused> {
        self.signed_by(&OpenPgpSign, entry, purpose, data)
    }

    /// The word `sign` for TEXT: the same checks, bound, clock and audit record as [`Self::sign`], but a canonical-text signature
    /// (OpenPGP type 0x01, the operator `openpgp-text-sign`: the text is hashed with CR LF line endings), as the cleartext
    /// signature framework needs it (apt's `InRelease`).
    ///
    /// # Errors
    /// The refusals of [`Self::sign`], and `purpose-not-text` for a purpose whose data does not allow a text signature (before
    /// any key is opened).
    pub fn sign_text(
        &self,
        entry: &EntryRef,
        purpose: &str,
        text: Vec<u8>,
    ) -> Result<DetachedSignature, SignRefused> {
        if !self.purposes.rule(purpose).is_some_and(|rule| rule.text) {
            return Err(if self.purposes.rule(purpose).is_some() {
                SignRefused::PurposeNotText
            } else {
                SignRefused::PurposeUnknown
            });
        }
        self.signed_by(&OpenPgpSignText, entry, purpose, text)
    }

    /// One signature of `operator`: the order of the guarantees above.
    fn signed_by<O>(
        &self,
        operator: &O,
        entry: &EntryRef,
        purpose: &str,
        data: Vec<u8>,
    ) -> Result<DetachedSignature, SignRefused>
    where
        O: Operator<Input = SignClaim, Yes = DetachedSignature>,
    {
        let rule = self
            .purposes
            .rule(purpose)
            .ok_or(SignRefused::PurposeUnknown)?;
        let data_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if data_len > self.purposes.max_data() {
            return Err(SignRefused::DataTooLarge);
        }
        let at = self.clock.now();
        if !self.bound.take(purpose, rule.per_hour, at) {
            return Err(SignRefused::RateLimited);
        }
        let (signature, data_sha256) = match self.made(operator, entry, purpose, data, at) {
            Ok(made) => made,
            Err(refused) => {
                self.bound.give_back(purpose, at);
                return Err(refused);
            }
        };
        let record = SignRecord {
            entry: entry.id(),
            version: entry.version(),
            purpose: purpose.to_owned(),
            fingerprint: signature.fingerprint().to_owned(),
            at,
            data_len,
            data_sha256,
        };
        self.audit
            .record(&record)
            .map_err(|_| SignRefused::AuditRefused)?;
        Ok(signature)
    }

    /// The signature of the operator; the claim (with the key) is dropped before this returns. The digest of the data is kept.
    fn made<O>(
        &self,
        operator: &O,
        entry: &EntryRef,
        purpose: &str,
        data: Vec<u8>,
        at: u64,
    ) -> Result<(DetachedSignature, String), SignRefused>
    where
        O: Operator<Input = SignClaim, Yes = DetachedSignature>,
    {
        let key = self.source.open_key(entry).map_err(SignRefused::Source)?;
        let digest = sha256_hex(&data);
        let claim = SignClaim {
            data,
            key,
            purpose: purpose.to_owned(),
            purposes: self.purposes.names(),
            notation_name: self.purposes.notation().to_owned(),
            at,
            max_data: self.purposes.max_data(),
        };
        let outcome = operator.decide(&claim);
        drop(claim);
        match outcome {
            Outcome::Yes(signature) => Ok((signature, digest)),
            Outcome::No(refusal) => Err(SignRefused::Operator(refusal.code)),
            Outcome::Nothing | Outcome::NotYet(_) => Err(SignRefused::SignFailed),
        }
    }
}

impl<S> fmt::Debug for VaultSigner<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSigner")
            .field("purposes", &self.purposes.names())
            .finish_non_exhaustive()
    }
}
