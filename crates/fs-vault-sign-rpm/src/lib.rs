//! An rpm package signed through the vault word `sign`: the header signature that `rpm -K`, `rpmkeys --checksig` and `dnf` check,
//! made by a key that never leaves the vault.
//!
//! Pattern: Adapter – the split of the work: the FORMAT side (the crate `fs-format-rpm`, feature `sign`: [`fs_format_rpm::sign_package`])
//! opens the package, checks it is the expected build field by field, computes the signed region (the main header; its payload
//! digest makes the signature cover the payload too) and rewrites the signature header around the packet. The VAULT side (`word`) is
//! the vault word `sign` as its `HeaderSigner`: the region in, one binary OpenPGP detached signature packet out.
//!
//! # Guarantees
//! 1. The key never enters this crate: [`fs_vault_sign::VaultSigner::sign`] opens it for one call; this crate sees the armored
//!    signature only and turns it into the binary packet the rpm header holds.
//! 2. Attestation first: the package's name, version, release and architecture must equal the expected ones (from the run object of
//!    the build) before the vault is asked; another package is refused with `package-unexpected` and nothing is signed.
//! 3. The purpose is fixed to `package` ([`PURPOSE`]), never the caller's; the vault's purposes data must list it, and an unknown
//!    purpose or any other refusal of the vault writes NO output.
//! 4. The time of the signature is the vault's clock. The SHA-256 of the signed region is in the answer and in the vault's audit
//!    record of the signature (the same digest).
//! 5. An input that carries a signature is refused unless re-signing is asked.
//! 6. The output is never the input and never an existing file; it is written to a temporary file in its folder and renamed.
//! 7. Limits of the format (named): the signature is header-only (v4 packet, as rpm 4.14 and later check it); the rpm tool accepts RSA
//!    and `EdDSA` (Ed25519) keys, which is what the vault imports. The package is held in memory (at most the ceiling of the format
//!    package); the vault signs only the header.

#![deny(missing_docs)]

mod output;
mod refusal;
mod sign;
mod word;

pub use refusal::SignRpmRefused;
pub use sign::{PURPOSE, RpmSignAsk, SignedRpm, sign_rpm};
