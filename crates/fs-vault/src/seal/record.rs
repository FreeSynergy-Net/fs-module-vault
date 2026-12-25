//! `ValueSeal` and the record of `vault.key` (the one record of the vault wave (a)+(b)): unseal the identity from the file, seal and open the payload.
//!
//! Pattern: Adapter – the seal lends its identity and envelope to the record; the record never sees the identity.

use fs_vault_envelope::{
    Ask, KeyFileText, KeyRecord, RecordCounter, Refusal as EnvelopeRefusal, Sealed, SealedIdentity,
    Unsealer,
};

use super::{ValueSeal, run_off_runtime};
use crate::open::OpenError;
use crate::repository::RepoError;

impl ValueSeal {
    /// Open the identity sealed in `vault.key` with the way: ONE prompt, off the runtime. The db has no identity row.
    ///
    /// # Errors
    /// `Unseal` with the one refusal of the way.
    pub(crate) fn unseal_from_file(
        unsealer: &dyn Unsealer,
        sealed: &SealedIdentity,
        ask: &dyn Ask,
    ) -> Result<Self, OpenError> {
        run_off_runtime(|| unsealer.unseal(sealed, ask)).map(Self::new)
    }

    /// Seal a key record to this identity (the payload of `vault.key`).
    ///
    /// # Errors
    /// The refusals of the envelope.
    pub(crate) fn seal_record(&self, record: &KeyRecord) -> Result<Sealed, EnvelopeRefusal> {
        record.seal(&self.envelope, &self.identity)
    }

    /// Open the payload of a `vault.key` text with this identity; the plain way word is compared with the sealed one.
    ///
    /// # Errors
    /// One refusal, no detail.
    pub(crate) fn open_record(&self, text: &KeyFileText) -> Result<KeyRecord, EnvelopeRefusal> {
        KeyRecord::open_file(&self.envelope, &self.identity, text)
    }

    /// The counter line of `vault.key` for the db named by `db` (its id hash text) at `generation` with count `value`, with a MAC under this identity.
    ///
    /// # Errors
    /// `Store("damaged row")`.
    pub(crate) fn record_counter(
        &self,
        db: &str,
        generation: u64,
        value: u64,
    ) -> Result<RecordCounter, RepoError> {
        RecordCounter::make(&self.identity, db.as_bytes(), generation, value)
            .map_err(|_| crate::row_shape::damaged())
    }

    /// The count a counter line of `vault.key` states, when its MAC belongs to this db, this generation and this identity.
    ///
    /// # Errors
    /// `Store("damaged row")`.
    pub(crate) fn record_counter_value(
        &self,
        line: &RecordCounter,
        db: &str,
        generation: u64,
    ) -> Result<u64, RepoError> {
        line.verified(&self.identity, db.as_bytes(), generation)
            .map_err(|_| crate::row_shape::damaged())
    }
}
