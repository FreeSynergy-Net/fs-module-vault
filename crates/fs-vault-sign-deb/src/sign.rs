//! Pattern: Facade – [`sign_release`]: the Release check, the two signatures through the vault (`InRelease`: the word `sign_text`
//! over the signed text of the cleartext framework, a text signature; `Release.gpg`: the word `sign` over the Release bytes, a
//! binary-document signature), and [`sign_release_file`] with the output.
//!
//! # Guarantees
//! 1. Order: the output place, the input and the Release shape are checked BEFORE the vault is asked; nothing is written unless
//!    the vault made both signatures with the same key.
//! 2. Each signature is one call of the vault word (one audit record each): the record of `InRelease` holds the SHA-256 of the
//!    signed text, the record of `Release.gpg` the SHA-256 of the Release bytes, as the answer names them.

use std::fmt::Write as _;
use std::path::Path;

use fs_vault_sign::{DetachedSignature, EntryRef, SignRefused, SigningKeySource, VaultSigner};
use pgp::packet::SignatureType;
use sha2::{Digest, Sha256};

use crate::packet::Answer;
use crate::release::ReleaseText;
use crate::{SignDebRefused, clearsign, output};

/// The two signed files of one apt Release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRelease {
    /// `InRelease`: the clear-signed Release text.
    pub in_release: Vec<u8>,
    /// `Release.gpg`: the armored detached signature of the Release bytes.
    pub release_gpg: Vec<u8>,
    /// The fingerprint of the primary key of the signer (upper-case hex), as the vault word gave it.
    pub fingerprint: String,
    /// The SHA-256 (lower-case hex) of the Release bytes (signed by `Release.gpg`).
    pub release_sha256: String,
    /// The SHA-256 (lower-case hex) of the signed text of `InRelease` (CR LF lines without trailing whitespace).
    pub text_sha256: String,
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// One answer of the vault word, checked to be one signature of the type `document`: the fingerprint and the answer.
fn checked(
    answer: Result<DetachedSignature, SignRefused>,
    document: SignatureType,
) -> Result<(String, Answer), SignDebRefused> {
    let signature = answer.map_err(SignDebRefused::Vault)?;
    let checked = Answer::of(signature.armored(), document)?;
    Ok((signature.fingerprint().to_owned(), checked))
}

/// The one purpose of repository metadata: fixed here, never the caller's (the vault's data must allow it, text included).
pub const PURPOSE: &str = "repo-metadata";

/// Signs the Release bytes `release` with the key of `entry` for the purpose [`PURPOSE`] (`repo-metadata`).
///
/// # Errors
/// [`SignDebRefused`]: `not-a-release-file`, `release-not-lf` (before the vault is asked); the vault's code (for example
/// `purpose-unknown`, `purpose-not-text`, `vault-locked`, `rate-limited`); `signature-unusable`.
pub fn sign_release<S: SigningKeySource>(
    release: &[u8],
    signer: &VaultSigner<S>,
    entry: &EntryRef,
) -> Result<SignedRelease, SignDebRefused> {
    let text = ReleaseText::parse(release)?.as_str();
    let canonical = clearsign::signed_text(text);
    let text_sha256 = sha256_hex(&canonical);
    let (fingerprint, inline) = checked(
        signer.sign_text(entry, PURPOSE, canonical),
        SignatureType::Text,
    )?;
    let (detached_by, detached) = checked(
        signer.sign(entry, PURPOSE, release.to_vec()),
        SignatureType::Binary,
    )?;
    if detached_by != fingerprint {
        return Err(SignDebRefused::SignatureUnusable);
    }
    Ok(SignedRelease {
        in_release: clearsign::message(text, inline.hash, &inline.armored).into_bytes(),
        release_gpg: detached.armored.into_bytes(),
        fingerprint,
        release_sha256: sha256_hex(release),
        text_sha256,
    })
}

/// Signs the Release file `release` and writes `InRelease` and `Release.gpg` into the folder `out` (the `dists/<suite>` folder).
///
/// # Errors
/// [`SignDebRefused`]: `output-exists` (before the input is read); `release-unreadable`; the refusals of [`sign_release`];
/// `output-unwritable`.
pub fn sign_release_file<S: SigningKeySource>(
    release: &Path,
    out: &Path,
    signer: &VaultSigner<S>,
    entry: &EntryRef,
) -> Result<SignedRelease, SignDebRefused> {
    output::free(out)?;
    let bytes = std::fs::read(release).map_err(|_| SignDebRefused::Unreadable)?;
    let made = sign_release(&bytes, signer, entry)?;
    output::write_both(out, &made)?;
    Ok(made)
}
