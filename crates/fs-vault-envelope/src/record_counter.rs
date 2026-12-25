//! `RecordCounter`: the counter of security-relevant writes as `vault.key` carries it (the fifth line), under a MAC.
//!
//! Pattern: Keyed hash over a canonical encoding – the same row MAC as the db rows (HKDF key of the vault identity, one label), over the db id hash, the
//! generation and the value. It sits BESIDE the sealed payload, not inside it, so a change of the counter needs the identity the core already holds and NO
//! run of the way's KDF (no password prompt per write). A line that does not verify is refused; so is a counter that belongs to another db or generation.
//!
//! Line: `<decimal value> <hex of the 32-byte MAC>`.

use crate::{Field, MAC_LEN, Refusal, RowMacKey, RowRef, VaultIdentity};

const LABEL: &str = "record-counter";
const FILE: &str = "vault.key";
const ID: &str = "counter";
/// The schema the counter MAC is made under (the schema word of the file format).
const SCHEMA: u32 = 2;

/// The counter line of `vault.key`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordCounter {
    value: u64,
    mac: [u8; MAC_LEN],
}

impl RecordCounter {
    /// The counter `value` of the db named by `db` (the bytes of its id hash) at `generation`, under `identity`.
    ///
    /// # Errors
    /// [`Refusal::Refused`] when the key cannot be derived (never in practice).
    pub fn make(
        identity: &VaultIdentity,
        db: &[u8],
        generation: u64,
        value: u64,
    ) -> Result<Self, Refusal> {
        let key = RowMacKey::derive(identity, LABEL)?;
        let mac = key.mac(&row(db), &fields(generation, value));
        Ok(Self { value, mac })
    }

    /// A counter that verifies nowhere: only for a test text that is never checked.
    #[must_use]
    pub const fn unchecked(value: u64) -> Self {
        Self {
            value,
            mac: [0; MAC_LEN],
        }
    }

    /// The value, when the MAC belongs to this db, this generation and this identity.
    ///
    /// # Errors
    /// [`Refusal::Refused`], one answer.
    pub fn verified(
        &self,
        identity: &VaultIdentity,
        db: &[u8],
        generation: u64,
    ) -> Result<u64, Refusal> {
        RowMacKey::derive(identity, LABEL)?.verify(
            &row(db),
            &fields(generation, self.value),
            &self.mac,
        )?;
        Ok(self.value)
    }

    /// The value, NOT checked (for a decision that is made only after `verified`).
    #[must_use]
    pub const fn value_unchecked(&self) -> u64 {
        self.value
    }

    pub(crate) fn render(&self) -> String {
        use std::fmt::Write;
        let mut s = format!("{} ", self.value);
        for b in self.mac {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    pub(crate) fn parse(line: &str) -> Result<Self, Refusal> {
        let (value, mac) = line.split_once(' ').ok_or(Refusal::Refused)?;
        if value.is_empty() || value.len() > 20 || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Refusal::Refused);
        }
        if value.len() > 1 && value.starts_with('0') {
            return Err(Refusal::Refused);
        }
        let value: u64 = value.parse().map_err(|_| Refusal::Refused)?;
        if mac.len() != MAC_LEN * 2 {
            return Err(Refusal::Refused);
        }
        let mut out = [0u8; MAC_LEN];
        for (i, pair) in mac.as_bytes().chunks(2).enumerate() {
            let hi = nibble(pair[0])?;
            let lo = nibble(pair[1])?;
            out[i] = hi << 4 | lo;
        }
        Ok(Self { value, mac: out })
    }
}

fn row(db: &[u8]) -> RowRef<'_> {
    RowRef {
        db,
        schema: SCHEMA,
        table: FILE,
        id: ID,
    }
}

fn fields(generation: u64, value: u64) -> [Field<'static>; 2] {
    [
        Field::Int(i64::from_be_bytes(generation.to_be_bytes())),
        Field::Int(i64::from_be_bytes(value.to_be_bytes())),
    ]
}

const fn nibble(b: u8) -> Result<u8, Refusal> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(Refusal::Refused),
    }
}
