//! Pattern: Adapter – [`Answer`], the armored answer of the vault word read as exactly one signature packet: its hash algorithm
//! (the `Hash:` line of `InRelease`) and the armor of that packet again (the signature block of `InRelease`, all of `Release.gpg`).
//!
//! # Guarantees
//! 1. No crypto: rPGP parses and armors the packet only; the signature was made by the vault word.
//! 2. Anything but one signature packet of the expected document type (text for `InRelease`, binary for `Release.gpg`) with a SHA-2
//!    hash is refused (`signature-unusable`); the `Hash:` line names the hash the packet uses.

use std::io::Cursor;

use pgp::composed::{ArmorOptions, Deserializable, DetachedSignature};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::SignatureType;

use crate::SignDebRefused;

/// One signature of the vault word, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    /// The armor name of the hash algorithm (`SHA512`).
    pub hash: &'static str,
    /// The armored packet, ended by LF.
    pub armored: String,
}

/// The armor name of a SHA-2 hash (`None` for anything else).
const fn hash_name(algorithm: HashAlgorithm) -> Option<&'static str> {
    match algorithm {
        HashAlgorithm::Sha256 => Some("SHA256"),
        HashAlgorithm::Sha384 => Some("SHA384"),
        HashAlgorithm::Sha512 => Some("SHA512"),
        HashAlgorithm::Sha224 => Some("SHA224"),
        _ => None,
    }
}

impl Answer {
    /// The checked answer of the armored text `armored`, a signature of the type `document`.
    ///
    /// # Errors
    /// [`SignDebRefused::SignatureUnusable`] when it is not exactly one signature of that type with a SHA-2 hash.
    pub(crate) fn of(armored: &str, document: SignatureType) -> Result<Self, SignDebRefused> {
        let unusable = |_| SignDebRefused::SignatureUnusable;
        let (mut packets, _) =
            DetachedSignature::from_armor_many(Cursor::new(armored)).map_err(unusable)?;
        let signature = packets
            .next()
            .ok_or(SignDebRefused::SignatureUnusable)?
            .map_err(unusable)?;
        if packets.next().is_some() || signature.signature.typ() != Some(document) {
            return Err(SignDebRefused::SignatureUnusable);
        }
        let hash = signature
            .signature
            .hash_alg()
            .and_then(hash_name)
            .ok_or(SignDebRefused::SignatureUnusable)?;
        let mut armored = signature
            .to_armored_string(ArmorOptions::default())
            .map_err(unusable)?;
        if !armored.ends_with('\n') {
            armored.push('\n');
        }
        Ok(Self { hash, armored })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_not_one_signature_packet_is_unusable() {
        let text = SignatureType::Text;
        assert_eq!(Answer::of("", text), Err(SignDebRefused::SignatureUnusable));
        assert_eq!(
            Answer::of("no armor at all", text),
            Err(SignDebRefused::SignatureUnusable)
        );
        let empty = "-----BEGIN PGP SIGNATURE-----\n\n-----END PGP SIGNATURE-----\n";
        assert_eq!(
            Answer::of(empty, text),
            Err(SignDebRefused::SignatureUnusable)
        );
    }

    #[test]
    fn only_sha2_hashes_have_a_name() {
        assert_eq!(hash_name(HashAlgorithm::Sha512), Some("SHA512"));
        assert_eq!(hash_name(HashAlgorithm::Sha256), Some("SHA256"));
        assert_eq!(hash_name(HashAlgorithm::Sha384), Some("SHA384"));
        assert_eq!(hash_name(HashAlgorithm::Sha224), Some("SHA224"));
        assert_eq!(hash_name(HashAlgorithm::Sha1), None);
        assert_eq!(hash_name(HashAlgorithm::Md5), None);
    }
}
