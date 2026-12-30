//! Pattern: Value Object – why an rpm package was not signed ([`SignRpmRefused`]): a closed set of stable words.
//!
//! # Guarantees
//! 1. No refusal carries key material, a passphrase or the package bytes: the vault's part is its stable code word only.

use std::fmt;

use fs_vault_sign::SignRefused;

/// Why `sign_rpm` wrote no signed package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignRpmRefused {
    /// The output is the input file.
    SameFile,
    /// The output exists already (nothing is overwritten).
    OutputExists,
    /// The input cannot be read or is not an rpm package the foreign crate opens.
    Unreadable,
    /// The package is not the expected `name-version-arch` (the attestation of the build).
    PackageUnexpected,
    /// The input carries a signature and re-signing was not asked.
    AlreadySigned,
    /// The vault word `sign` said no (its stable code).
    Vault(SignRefused),
    /// The answer of the vault is not one signature packet, or the rpm crate refused to insert it.
    SignatureUnusable,
    /// The output could not be written (the temporary file is removed).
    Write,
}

impl SignRpmRefused {
    /// The stable word of the refusal.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::SameFile => "output-is-input",
            Self::OutputExists => "output-exists",
            Self::Unreadable => "input-unreadable",
            Self::PackageUnexpected => "package-unexpected",
            Self::AlreadySigned => "already-signed",
            Self::Vault(refused) => refused.code(),
            Self::SignatureUnusable => "signature-unusable",
            Self::Write => "output-unwritable",
        }
    }
}

impl fmt::Display for SignRpmRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for SignRpmRefused {}
