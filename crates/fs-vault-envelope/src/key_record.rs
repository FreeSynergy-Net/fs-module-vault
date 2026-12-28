//! `KeyRecord`: what `vault.key` protects: the file key of `vault.db`, the id and the generation of the db it belongs to, and the way.
//!
//! Pattern: Envelope Encryption (one record) – the way seals the vault identity exactly as before (one prompt, one KDF run); this payload is
//! age-sealed TO that identity, so a changed byte is refused (AEAD) and nothing here changes the `Unsealer` trait. The db id and the generation sit
//! INSIDE the sealed bytes (X2: age has no associated data); the reader compares them with the db's binding before it reads any vault row.
//!
//! Plaintext layout (fixed, exact length, nothing else is accepted): schema word (u16, big endian) · way word length (u8) · way word (UTF-8) ·
//! db id (16 bytes) · generation (u64, big endian) · file key (32 bytes).

use std::fmt;

use fs_core_value::ObjectId;

use crate::secret::Secret;

use crate::{Binding, EntryVersion, Refusal, Sealed, ValueEnvelope, VaultIdentity};

/// The one schema word of this layout; a reader of another word refuses.
pub const RECORD_SCHEMA: u16 = 1;
/// Bytes of the file key.
pub const FILE_KEY_LEN: usize = 32;
const WAY_MAX: usize = 64;

/// The header binding of every record: the envelope needs one; the real db id and generation are inside the payload.
fn reserved() -> Binding {
    Binding::new(
        ObjectId::from_bytes([
            0x01, 0x90, 0xaa, 0xaa, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x4b,
        ])
        .expect("a fixed version 7 id"),
        EntryVersion::new(0),
    )
}

/// The random id of a db: 16 bytes from the OS random source, no version or layout (it is not an object id).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DbId(pub [u8; 16]);

/// Which db a record belongs to: its random id and how often its key was rotated (`vault.key.next` carries the next generation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DbBinding {
    /// The random id the db carries (a hash of it is stored in the db).
    pub id: DbId,
    /// Grows by one with every rotation of the file key.
    pub generation: u64,
}

impl DbBinding {
    /// The binding of a NEW db: 16 bytes from the OS random source, generation 0.
    ///
    /// # Errors
    /// [`Refusal::Refused`] when the OS gives no randomness (the caller makes nothing).
    pub fn fresh() -> Result<Self, Refusal> {
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|_| Refusal::Refused)?;
        Ok(Self {
            id: DbId(id),
            generation: 0,
        })
    }

    /// The binding of the next rotation: the same db, generation + 1 (it only grows).
    ///
    /// # Errors
    /// [`Refusal::Refused`] at the end of the range.
    pub fn rotated(self) -> Result<Self, Refusal> {
        let generation = self.generation.checked_add(1).ok_or(Refusal::Refused)?;
        Ok(Self { generation, ..self })
    }
}

/// The opened record. The file key is wiped on drop and never printed.
pub struct KeyRecord {
    binding: DbBinding,
    way: String,
    file_key: Secret<Vec<u8>>,
}

impl fmt::Debug for KeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyRecord(<hidden>)")
    }
}

impl KeyRecord {
    /// A record for `binding`, sealed by `way`.
    ///
    /// # Errors
    /// [`Refusal::Refused`] when the file key is not exactly [`FILE_KEY_LEN`] bytes or the way word is empty, too long or not one word.
    pub fn new(binding: DbBinding, way: &str, file_key: Secret<Vec<u8>>) -> Result<Self, Refusal> {
        let word = !way.is_empty()
            && way.len() <= WAY_MAX
            && way
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !word || file_key.expose_secret().len() != FILE_KEY_LEN {
            return Err(Refusal::Refused);
        }
        Ok(Self {
            binding,
            way: way.to_owned(),
            file_key,
        })
    }

    /// The db this record belongs to.
    #[must_use]
    pub const fn binding(&self) -> DbBinding {
        self.binding
    }

    /// The way word that sealed the identity (compared with the plain word of the file by the caller).
    #[must_use]
    pub fn way(&self) -> &str {
        &self.way
    }

    /// The file key, for `vault.db` only.
    #[must_use]
    pub const fn file_key(&self) -> &Secret<Vec<u8>> {
        &self.file_key
    }

    /// Seal the payload to `identity`'s recipient.
    ///
    /// # Errors
    /// The refusals of [`ValueEnvelope::seal`].
    pub fn seal(
        &self,
        envelope: &dyn ValueEnvelope,
        identity: &VaultIdentity,
    ) -> Result<Sealed, Refusal> {
        let mut bytes = Vec::with_capacity(2 + 1 + self.way.len() + 16 + 8 + FILE_KEY_LEN);
        bytes.extend_from_slice(&RECORD_SCHEMA.to_be_bytes());
        // The way word is at most WAY_MAX (64) bytes: it fits a byte.
        bytes.push(u8::try_from(self.way.len()).map_err(|_| Refusal::Refused)?);
        bytes.extend_from_slice(self.way.as_bytes());
        bytes.extend_from_slice(&self.binding.id.0);
        bytes.extend_from_slice(&self.binding.generation.to_be_bytes());
        bytes.extend_from_slice(self.file_key.expose_secret());
        let plain = Secret::new(bytes);
        envelope.seal(reserved(), &plain, &[identity.to_recipient()])
    }

    /// Open a sealed payload with `identity`.
    ///
    /// # Errors
    /// [`Refusal::Refused`], one answer without detail, for a wrong identity, a changed byte, another schema word, a wrong length or a bad way word;
    /// [`Refusal::Mismatch`] never leaves here (it is folded into `Refused`: the caller learns nothing about which check failed).
    pub fn open(
        envelope: &dyn ValueEnvelope,
        identity: &VaultIdentity,
        sealed: &Sealed,
    ) -> Result<Self, Refusal> {
        let plain = envelope
            .open(reserved(), sealed, identity)
            .map_err(|_| Refusal::Refused)?;
        parse(plain.expose_secret())
    }

    /// Open the payload of a file and check the PLAIN way word of the file against the one inside (a flipped plain word is refused).
    ///
    /// # Errors
    /// [`Refusal::Refused`], one answer, for everything [`KeyRecord::open`] refuses and for a way word that differs.
    pub fn open_file(
        envelope: &dyn ValueEnvelope,
        identity: &VaultIdentity,
        file: &crate::KeyFileText,
    ) -> Result<Self, Refusal> {
        let record = Self::open(envelope, identity, &file.payload)?;
        if record.way == file.way {
            Ok(record)
        } else {
            Err(Refusal::Refused)
        }
    }
}

fn parse(b: &[u8]) -> Result<KeyRecord, Refusal> {
    let bad = || Refusal::Refused;
    let (schema, rest) = b.split_first_chunk::<2>().ok_or_else(bad)?;
    if u16::from_be_bytes(*schema) != RECORD_SCHEMA {
        return Err(bad());
    }
    let (len, rest) = rest.split_first().ok_or_else(bad)?;
    let len = usize::from(*len);
    if rest.len() != len + 16 + 8 + FILE_KEY_LEN {
        return Err(bad());
    }
    let (way, rest) = rest.split_at(len);
    let (id, rest) = rest.split_first_chunk::<16>().ok_or_else(bad)?;
    let (generation, key) = rest.split_first_chunk::<8>().ok_or_else(bad)?;
    let way = std::str::from_utf8(way).map_err(|_| bad())?;
    KeyRecord::new(
        DbBinding {
            id: DbId(*id),
            generation: u64::from_be_bytes(*generation),
        },
        way,
        Secret::new(key.to_vec()),
    )
}
