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
    /// The input cannot be read or is not an rpm package the format package reads.
    Unreadable,
    /// The input is larger than the format package signs.
    TooLarge,
    /// The package is not the expected name, version, release and architecture (the attestation of the build).
    PackageUnexpected,
    /// The signature header of the input has a form the format package does not rewrite.
    FormUnsupported,
    /// The input carries a signature and re-signing was not asked.
    AlreadySigned,
    /// The vault word `sign` said no (its stable code).
    Vault(SignRefused),
    /// The answer of the vault is not one signature packet, or the format package refused it.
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
            Self::TooLarge => "input-too-large",
            Self::PackageUnexpected => "package-unexpected",
            Self::FormUnsupported => "form-unsupported",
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
