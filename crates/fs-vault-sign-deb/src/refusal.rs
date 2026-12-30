//! Pattern: Value Object – why an apt Release file was not signed ([`SignDebRefused`]): a closed set of stable words.
//!
//! # Guarantees
//! 1. No refusal carries key material, a passphrase or the Release bytes: the vault's part is its stable code word only.

use std::fmt;

use fs_vault_sign::SignRefused;

/// Why no `InRelease` and no `Release.gpg` were made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignDebRefused {
    /// `InRelease` or `Release.gpg` exists already in the output folder (nothing is overwritten).
    OutputExists,
    /// The Release file cannot be read.
    Unreadable,
    /// The bytes are not an apt Release file: empty, not UTF-8, a NUL byte, an empty line inside, no field line first, no `Suite:`
    /// or `Codename:` field, or no `SHA256:` field.
    NotARelease,
    /// The Release file has a carriage return: apt Release files end their lines with LF only, and `Release.gpg` signs the bytes as
    /// they are while `InRelease` signs the normalized text, so both would cover different texts.
    LineEndings,
    /// The vault word `sign` said no (its stable code).
    Vault(SignRefused),
    /// The answer of the vault is not one signature packet of the expected type (text for `InRelease`, binary for `Release.gpg`)
    /// with a SHA-2 hash.
    SignatureUnusable,
    /// The output could not be written (the temporary files are removed).
    Write,
}

impl SignDebRefused {
    /// The stable word of the refusal.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::OutputExists => "output-exists",
            Self::Unreadable => "release-unreadable",
            Self::NotARelease => "not-a-release-file",
            Self::LineEndings => "release-not-lf",
            Self::Vault(refused) => refused.code(),
            Self::SignatureUnusable => "signature-unusable",
            Self::Write => "output-unwritable",
        }
    }
}

impl fmt::Display for SignDebRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for SignDebRefused {}
