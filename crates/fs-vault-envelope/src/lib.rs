//! The one envelope of a vault value (RISK-vault M3, CUT-vault-door D9 / VA-M6).
//!
//! Pattern: Adapter – one envelope for a value; the standard is age v1 (`age-encryption.org/v1`), no second format.
//!
//! A value is not stored as it is. The vault puts it into a `SealedValue` (entry id, version, value; canonical
//! Cap'n Proto of the private schema in `schema/sealed_value.capnp`) and seals that with age to the vault's own
//! recipient. After opening, the header is compared with the [`Binding`] the caller expects: a value moved to
//! another entry, or an old value under a newer row, is a [`Refusal::Mismatch`].
//!
//! What this does NOT catch (CUT-vault-door VA-M7, D9b): a whole row put back (metadata, version and ciphertext
//! together) and a restore of the whole store. No protection against a program of the same OS user.
//!
//! Honest limit: the age stream buffers are not all wiped by us. The Cap'n Proto builders are: they work in scratch space of ours that is
//! wiped when the builder is dropped (`header.rs`).

mod age_envelope;
mod ask;
mod binding;
mod entry_key;
mod header;
mod key_record;
mod key_text;
mod keys;
mod record_counter;
mod refusal;
mod row_mac;
mod sealed;
#[allow(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    dead_code,
    unused_qualifications,
    missing_docs
)]
mod sealed_value_capnp;
mod unsealer;

pub mod kit;

pub use age_envelope::AgeEnvelope;
pub use ask::{Ask, ConfirmLine, NoPerson, Passphrase, Purpose};
pub use binding::{Binding, EntryVersion};
pub use entry_key::{EntryKey, WrappedKey};
pub use fs_kernel_registry::Keyed;
pub use key_record::{DbBinding, FILE_KEY_LEN, KeyRecord, RECORD_SCHEMA};
pub use key_text::{FILE_MAX, KeyFileText, LINE_MAX};
pub use keys::{Recipient, VaultIdentity};
pub use record_counter::RecordCounter;
pub use refusal::Refusal;
pub use row_mac::{Field, MAC_LEN, RowMacKey, RowRef};
pub use sealed::Sealed;
pub use unsealer::{Proof, SealedIdentity, UnsealRefusal, Unsealer};

use fs_kernel_types::Secret;

/// Pattern: Adapter – one envelope for a value (standard: age v1); a new envelope kind is a new object behind this trait.
pub trait ValueEnvelope: Send + Sync {
    /// Seal `value` for `recipients`, bound to `bind` (entry id and version are inside the sealed bytes).
    ///
    /// # Errors
    /// [`Refusal::NoRecipient`] for an empty list, [`Refusal::TooLarge`] for a value over the floor,
    /// [`Refusal::Refused`] when the envelope cannot be made.
    fn seal(
        &self,
        bind: Binding,
        value: &Secret<Vec<u8>>,
        recipients: &[Recipient],
    ) -> Result<Sealed, Refusal>;

    /// Open `sealed` with `identity` and check that it belongs to `bind`.
    ///
    /// # Errors
    /// [`Refusal::Mismatch`] when the opened header is not `bind` (a value of another entry, an older version under
    /// a newer row); [`Refusal::Refused`], without detail, for a wrong identity or damaged bytes.
    fn open(
        &self,
        bind: Binding,
        sealed: &Sealed,
        identity: &VaultIdentity,
    ) -> Result<Secret<Vec<u8>>, Refusal>;
}
