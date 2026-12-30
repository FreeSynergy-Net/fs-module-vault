//! An apt Release file signed through the vault word `sign`: `InRelease` (the clear-signed Release) and `Release.gpg` (its armored
//! detached signature), the two files `apt-get update` checks with the key of `signed-by=`, made by a key that never leaves the vault.
//!
//! Pattern: Facade – [`sign_release`] over three parts: the Release shape (`release`), the OpenPGP cleartext signature framework
//! (`clearsign`, RFC 4880 §7 / RFC 9580 §7, as `GnuPG` writes it) and the answer of the vault word read as one packet (`packet`);
//! [`sign_release_file`] adds the two outputs (`output`).
//!
//! # Guarantees
//! 1. The key never enters this crate: [`fs_vault_sign::VaultSigner::sign_text`] and [`fs_vault_sign::VaultSigner::sign`] open it
//!    for one call each; this crate sees the armored signatures only.
//! 2. The Release is checked before the vault is asked (one paragraph of deb822 fields with `Suite:` or `Codename:` and `SHA256:`,
//!    LF lines only); anything else is refused and nothing is signed.
//! 3. The purpose is fixed to `repo-metadata` ([`PURPOSE`]), never the caller's; the vault's purposes data must list it with
//!    `text = true` (else `purpose-unknown` / `purpose-not-text`, before any key is opened); a refusal of the vault writes NO output. One Release takes two signatures (two places of the purpose's hourly bound).
//! 4. The time of both signatures is the vault's clock. The answer names the SHA-256 of the Release (the vault's audit record of
//!    `Release.gpg`) and of the signed text of `InRelease` (its audit record).
//! 5. The outputs are never overwritten and are written through temporary files in the output folder.
//! 6. Named limits: the packages themselves stay unsigned, as apt practice is (apt trusts a package through the `SHA256` of the
//!    signed `Packages` index the Release lists). The `InRelease` signature is a canonical-text signature (type 0x01, the vault
//!    word `sign_text`): `sqv` (apt 3, Sequoia) hashes a cleartext message in text mode only for a text signature and refuses a
//!    binary-document one, `gpgv` takes both; the container check runs both verifiers.

#![deny(missing_docs)]

mod clearsign;
mod output;
mod packet;
mod refusal;
mod release;
mod sign;

pub use output::{IN_RELEASE_FILE, RELEASE_GPG_FILE};
pub use refusal::SignDebRefused;
pub use sign::{PURPOSE, SignedRelease, sign_release, sign_release_file};
