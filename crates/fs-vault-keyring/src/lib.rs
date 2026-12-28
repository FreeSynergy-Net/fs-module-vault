//! How the vault's own identity is opened: the `Unsealer` registry (RISK-vault M2, §7; user decision of 08.12.2026).
//!
//! Pattern: Strategy + Registry – one way to open the vault's own identity per object behind [`Unsealer`], found by
//! key in ONE registry; a new way (security key, TPM) is a new object, no existing file changes. The PASSPHRASE
//! object is the default (a person knows it, so a lock can mean something); the OS keyring stays selectable as
//! "convenient, no lock" and proves nothing, so the capability "lock" is never offered under it.
//!
//! Also here: `OsKeyring`, the secret store over the keyring of the system (for the keyring way) (Adapter over keyring-core; Secret
//! Service on Linux, Credential Manager on Windows).
//!
//! Which object is active, how hard the passphrase is stretched and how long an unlocked session lives is DATA of
//! an [`UnsealProfile`], parsed once at the edge; code keeps only security floors. The passphrase arrives through an
//! [`Ask`] handed in by the caller: this crate never reads stdin or the environment and never prompts.

mod account;
mod keyring;
#[cfg(target_os = "linux")]
mod linux;
mod passphrase;
mod profile;
mod profile_values;
mod registry;
mod ring_unsealer;
#[cfg(windows)]
mod windows;

pub mod kit;

pub use account::{FILE_KEY_SERVICE, IDENTITY_SERVICE, KeyAccount, SourceError};
pub use fs_vault_envelope::{
    Ask, NoPerson, Passphrase, Proof, Purpose, SealedIdentity, UnsealRefusal, Unsealer,
};
pub use keyring::OsKeyring;
pub use passphrase::{KEY as PASSPHRASE_KEY, PassphraseUnsealer};
pub use profile::{Offer, RawProfile, UnsealProfile};
pub use profile_values::{ProfileRefusal, SessionLife, UnsealerKey, WorkFactor};
pub use registry::{Refused, Unsealers};
pub use ring_unsealer::OsKeyringUnsealer;
