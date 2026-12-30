//! Pattern: Facade – [`sign_rpm`]: the attestation check, the signature through the vault word, the atomic output.
//!
//! # Guarantees
//! 1. Order: the output place, the input, the expected `name-version-arch` and an earlier signature are checked BEFORE the vault is
//!    asked; nothing is written unless the vault signed and the rpm crate inserted the packet.

use std::path::Path;

use fs_vault_sign::{EntryRef, SigningKeySource, VaultSigner};
use rpm::{IndexSignatureTag, Package};

use crate::{SignRpmRefused, output, word};

/// What is asked of [`sign_rpm`] besides the files and the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpmSignAsk<'a> {
    /// The purpose of the vault's purposes data (`package` for packages).
    pub purpose: &'a str,
    /// The `name-version-arch` the build's run object names; the package must be exactly that.
    pub expect: &'a str,
    /// Re-sign: an input that carries signatures loses them first (without it such an input is refused).
    pub resign: bool,
}

/// The answer of [`sign_rpm`]: the package at the output is signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRpm {
    /// The fingerprint of the primary key of the signer (upper-case hex), as the vault word gave it.
    pub fingerprint: String,
    /// The SHA-256 (lower-case hex) of the signed region, the main header of the package.
    pub signed_sha256: String,
}

/// Whether the package carries any signature: a header one (`OPENPGP`, `RSA`, `DSA`) or a legacy one over header and payload
/// (`PGP`, `GPG`).
fn carries_signature(package: &Package) -> Result<bool, SignRpmRefused> {
    let header = &package.metadata.signature;
    let legacy = [
        IndexSignatureTag::RPMSIGTAG_PGP,
        IndexSignatureTag::RPMSIGTAG_GPG,
    ]
    .into_iter()
    .any(|tag| header.entry_is_present(tag));
    let raw = package
        .raw_signatures()
        .map_err(|_| SignRpmRefused::Unreadable)?;
    Ok(legacy || !raw.is_empty())
}

/// The `name-version-arch` of the package (`None` when a tag is missing).
fn built(package: &Package) -> Option<String> {
    let meta = &package.metadata;
    Some(format!(
        "{}-{}-{}",
        meta.get_name().ok()?,
        meta.get_version().ok()?,
        meta.get_arch().ok()?
    ))
}

/// Signs the package `input` with the key of `entry` as `ask` says and writes the signed package to `output`.
///
/// # Errors
/// [`SignRpmRefused`]: `output-is-input`, `output-exists` (before the input is read); `input-unreadable`; `package-unexpected`;
/// `already-signed`; the vault's code (for example `purpose-unknown`, `vault-locked`, `rate-limited`); `signature-unusable`;
/// `output-unwritable`.
pub fn sign_rpm<S: SigningKeySource>(
    input: &Path,
    output: &Path,
    signer: &VaultSigner<S>,
    entry: &EntryRef,
    ask: &RpmSignAsk<'_>,
) -> Result<SignedRpm, SignRpmRefused> {
    output::free(input, output)?;
    let mut package = Package::open(input).map_err(|_| SignRpmRefused::Unreadable)?;
    if built(&package).as_deref() != Some(ask.expect) {
        return Err(SignRpmRefused::PackageUnexpected);
    }
    let carries = carries_signature(&package)?;
    if carries && !ask.resign {
        return Err(SignRpmRefused::AlreadySigned);
    }
    if carries {
        package
            .clear_signatures()
            .map_err(|_| SignRpmRefused::Unreadable)?;
    }
    let vault_word = word::VaultWord::new(signer, entry, ask.purpose);
    package
        .sign(&vault_word)
        .map_err(|error| word::refusal_of(error, SignRpmRefused::SignatureUnusable))?;
    let (fingerprint, signed_sha256) = vault_word
        .into_made()
        .ok_or(SignRpmRefused::SignatureUnusable)?;
    output::write_atomically(&package, output)?;
    Ok(SignedRpm {
        fingerprint,
        signed_sha256,
    })
}
