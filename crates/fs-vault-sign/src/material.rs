//! Pattern: Value Object – [`KeyMaterial`], the sealed value of one signing-key entry: the armored OpenPGP secret key and, when it is
//! locked, its passphrase, in one fixed layout.
//!
//! Layout (exact length, nothing after it): the magic `fs-vault-signing-key` and the layout version byte 1; the length of the armored
//! key (u32, big endian) and its UTF-8 bytes; the length of the passphrase (u32, big endian, 0 = none) and its UTF-8 bytes.
//!
//! # Guarantees
//! 1. The bytes live only in a [`Secret`] (wiped on drop, never printed); the buffer is reserved once at its final size.
//! 2. The value of another kind (a password, a token) never reads as a signing key: the magic, the version and every length are
//!    checked, and the answer is one `None` for every flaw.
//! 3. The key handed to the operator is made from the checked bytes for one call; the operator's own key type wipes it on drop.

use std::fmt;

use fs_operator_signature_sign::{MAX_SECRET_KEY_BYTES, SigningKey};
use fs_vault_envelope::{Passphrase, Secret};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"fs-vault-signing-key\x01";
/// The longest passphrase a signing key may carry (bytes).
const MAX_PASSPHRASE_BYTES: usize = 4096;

/// The sealed value of a signing-key entry. Opaque: it is made from the key the owner imports, or read from an opened entry, and
/// it is only sealed or turned into the operator's key.
pub struct KeyMaterial(Secret<Vec<u8>>);

fn length(bytes: usize) -> Option<[u8; 4]> {
    u32::try_from(bytes).ok().map(u32::to_be_bytes)
}

fn split(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (head, rest) = bytes.split_first_chunk::<4>()?;
    let len = usize::try_from(u32::from_be_bytes(*head)).ok()?;
    (rest.len() >= len).then(|| rest.split_at(len))
}

/// The armored key and the passphrase (empty = none) of a well-formed layout.
fn parts(bytes: &[u8]) -> Option<(&str, &str)> {
    let rest = bytes.strip_prefix(MAGIC)?;
    let (armored, rest) = split(rest)?;
    let (passphrase, rest) = split(rest)?;
    let fits = rest.is_empty()
        && !armored.is_empty()
        && armored.len() <= MAX_SECRET_KEY_BYTES
        && passphrase.len() <= MAX_PASSPHRASE_BYTES;
    if !fits {
        return None;
    }
    Some((
        std::str::from_utf8(armored).ok()?,
        std::str::from_utf8(passphrase).ok()?,
    ))
}

impl KeyMaterial {
    /// The material of an armored secret key and its passphrase (`None` = the key is not locked). `None` when the key is empty or
    /// longer than the operator reads, or the passphrase is over 4096 bytes.
    #[must_use]
    pub fn new(armored: &Secret<String>, passphrase: Option<&Passphrase>) -> Option<Self> {
        let armored = armored.expose_secret().as_bytes();
        let passphrase = passphrase.map_or(&[][..], |p| p.expose().as_bytes());
        // The lengths are checked before a byte is copied: no unwiped buffer is left on a refusal.
        let (armored_len, passphrase_len) = (length(armored.len())?, length(passphrase.len())?);
        // Reserved once at the final size, so the buffer never grows (a growth would free an unwiped copy); wiped while it is built.
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            MAGIC.len() + 8 + armored.len() + passphrase.len(),
        ));
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&armored_len);
        bytes.extend_from_slice(armored);
        bytes.extend_from_slice(&passphrase_len);
        bytes.extend_from_slice(passphrase);
        let material = Self(Secret::new(std::mem::take(&mut *bytes)));
        parts(material.0.expose_secret())
            .is_some()
            .then_some(material)
    }

    /// The material of an opened entry; `None` when the value is not a signing key of this layout.
    #[must_use]
    pub fn from_opened(value: Secret<Vec<u8>>) -> Option<Self> {
        parts(value.expose_secret()).is_some().then(|| Self(value))
    }

    /// The bytes to seal (for the store of the entries; never logged).
    #[must_use]
    pub const fn value(&self) -> &Secret<Vec<u8>> {
        &self.0
    }

    /// The operator's key for one call: the two texts are copied once into the operator's wiping wrappers.
    pub(crate) fn signing_key(&self) -> SigningKey {
        let (armored, passphrase) = parts(self.0.expose_secret()).unwrap_or(("", ""));
        let passphrase = (!passphrase.is_empty()).then(|| passphrase.to_owned());
        SigningKey::from_armored(armored.to_owned(), passphrase)
    }
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyMaterial(<hidden>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(value: &str) -> Secret<String> {
        Secret::new(value.to_owned())
    }

    #[test]
    fn the_layout_reads_back_and_a_flaw_anywhere_is_refused() {
        let passphrase = Passphrase::new("pass".to_owned());
        let material = KeyMaterial::new(&text("ARMORED"), passphrase.as_ref()).expect("material");
        let bytes = material.value().expose_secret().clone();
        assert_eq!(parts(&bytes), Some(("ARMORED", "pass")));
        assert!(KeyMaterial::from_opened(Secret::new(bytes.clone())).is_some());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(
            KeyMaterial::from_opened(Secret::new(longer)).is_none(),
            "a byte after the end"
        );
        let mut magic = bytes.clone();
        magic[0] ^= 1;
        assert!(
            KeyMaterial::from_opened(Secret::new(magic)).is_none(),
            "another magic"
        );
        let mut version = bytes;
        version[MAGIC.len() - 1] = 2;
        assert!(
            KeyMaterial::from_opened(Secret::new(version)).is_none(),
            "another layout version"
        );
        assert!(
            KeyMaterial::from_opened(Secret::new(b"a password".to_vec())).is_none(),
            "a password"
        );
        assert!(KeyMaterial::new(&text(""), None).is_none(), "an empty key");
    }

    #[test]
    fn a_key_without_passphrase_reads_back_as_none() {
        let material = KeyMaterial::new(&text("ARMORED"), None).expect("material");
        assert_eq!(
            parts(material.value().expose_secret()),
            Some(("ARMORED", ""))
        );
        assert_eq!(format!("{material:?}"), "KeyMaterial(<hidden>)");
    }
}
