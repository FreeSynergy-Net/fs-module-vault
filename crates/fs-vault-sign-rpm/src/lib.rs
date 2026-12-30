//! An rpm package signed through the vault word `sign`: the header signature that `rpm -K`, `rpmkeys --checksig` and `dnf` check,
//! made by a key that never leaves the vault.
//!
//! Pattern: Adapter – the split of the work: the FORMAT side (today the foreign `rpm` crate, unforked, `=0.30.2`, in [`sign_rpm`]
//! and `output`; a card moves it into the format crate `fs-format-rpm`) opens the package, checks it is the expected build, computes
//! the signed region (the main header; its payload digest makes the signature cover the payload too) and inserts the packet into
//! the signature header (the tag `RPMSIGTAG_OPENPGP`, the legacy tag `RPMSIGTAG_RSA` or `RPMSIGTAG_DSA` of the algorithm, the
//! header digests). The VAULT side (`word`) is the vault word `sign` behind the crate's own `Signing` trait: the region in, one
//! binary OpenPGP detached signature packet out.
//!
//! # Guarantees
//! 1. The key never enters this crate: [`fs_vault_sign::VaultSigner::sign`] opens it for one call; this crate sees the armored
//!    signature only and turns it into the binary packet the rpm header holds.
//! 2. Attestation first: the package's `name-version-arch` must equal the expected one (from the run object of the build) before
//!    the vault is asked; another package is refused with `package-unexpected` and nothing is signed.
//! 3. The purpose is the caller's and must be one of the vault's purposes data (`package` for packages); an unknown purpose or any
//!    other refusal of the vault writes NO output.
//! 4. The time of the signature is the vault's clock, never the time the rpm crate offers. The SHA-256 of the signed region is in
//!    the answer and in the vault's audit record of the signature (the same digest).
//! 5. An input that carries a signature is refused unless re-signing is asked; re-signing removes every earlier signature first.
//! 6. The output is never the input and never an existing file; it is written to a temporary file in its folder and renamed.
//! 7. Limits of the format (named): the signature is header-only (v4 packet, as rpm 4.14 and later check it); the rpm tool accepts
//!    RSA and `EdDSA` (Ed25519) keys, which is what the vault imports (v4, Ed25519 or RSA of at least 3072 bits). The foreign crate
//!    reads the whole package into memory; the vault signs only the header (well inside its largest data).

#![deny(missing_docs)]

mod output;
mod refusal;
mod sign;
mod word;

pub use refusal::SignRpmRefused;
pub use sign::{RpmSignAsk, SignedRpm, sign_rpm};
