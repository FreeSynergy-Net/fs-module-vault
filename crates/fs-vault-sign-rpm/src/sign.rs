//! Pattern: Facade – [`sign_rpm`]: the input read once, the signature through the format package and the vault word, the atomic output.
//!
//! # Guarantees
//! 1. Order: the output place, the size of the input, the expected `name`, `version`, `release` and `arch` (field by field) and an
//!    earlier signature are checked BEFORE the vault is asked; nothing is written unless the vault signed and the format package
//!    inserted the packet.

use std::path::Path;

use fs_format_rpm::{SIGN_CEILING, SignAsk, SignPackageError, sign_package};
use fs_vault_sign::{EntryRef, SigningKeySource, VaultSigner};

use crate::{SignRpmRefused, output, word};

/// The one purpose of an rpm header signature: fixed here, never the caller's (the vault's purposes data must list it).
pub const PURPOSE: &str = "package";

/// What is asked of [`sign_rpm`] besides the files and the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpmSignAsk<'a> {
    /// The package name the build's run object names.
    pub name: &'a str,
    /// The version it names.
    pub version: &'a str,
    /// The release it names.
    pub release: &'a str,
    /// The architecture it names.
    pub arch: &'a str,
    /// Re-sign: an input that carries a signature loses it first (without it such an input is refused).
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

/// Signs the package `input` with the key of `entry` as `ask` says and writes the signed package to `output`.
///
/// # Errors
/// [`SignRpmRefused`]: `output-is-input`, `output-exists` (before the input is read); `input-too-large`; `input-unreadable`;
/// `package-unexpected`; `already-signed`; `form-unsupported`; the vault's code (for example `purpose-unknown`, `vault-locked`,
/// `rate-limited`); `signature-unusable`; `output-unwritable`.
pub fn sign_rpm<S: SigningKeySource>(
    input: &Path,
    output: &Path,
    signer: &VaultSigner<S>,
    entry: &EntryRef,
    ask: &RpmSignAsk<'_>,
) -> Result<SignedRpm, SignRpmRefused> {
    output::free(input, output)?;
    let size = std::fs::metadata(input)
        .map_err(|_| SignRpmRefused::Unreadable)?
        .len();
    if size > SIGN_CEILING {
        return Err(SignRpmRefused::TooLarge);
    }
    let bytes = std::fs::read(input).map_err(|_| SignRpmRefused::Unreadable)?;
    let vault_word = word::VaultWord::new(signer, entry);
    let made = sign_package(
        &bytes,
        &vault_word,
        &SignAsk {
            name: ask.name,
            version: ask.version,
            release: ask.release,
            arch: ask.arch,
            resign: ask.resign,
        },
    )
    .map_err(|error| match error {
        SignPackageError::Signer(refused) => refused,
        SignPackageError::TooLarge => SignRpmRefused::TooLarge,
        SignPackageError::PackageUnexpected => SignRpmRefused::PackageUnexpected,
        SignPackageError::AlreadySigned => SignRpmRefused::AlreadySigned,
        SignPackageError::FormUnsupported => SignRpmRefused::FormUnsupported,
        SignPackageError::SignatureUnusable => SignRpmRefused::SignatureUnusable,
        SignPackageError::Unreadable => SignRpmRefused::Unreadable,
    })?;
    let fingerprint = vault_word
        .into_fingerprint()
        .ok_or(SignRpmRefused::SignatureUnusable)?;
    output::write_atomically(&made.bytes, output)?;
    Ok(SignedRpm {
        fingerprint,
        signed_sha256: made.signed_sha256,
    })
}
