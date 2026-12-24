//! `RowMacKey`: the MAC of one row of the vault file (W7 of the vault wave (a)+(b)).
//!
//! Pattern: Keyed hash over a canonical encoding – the page encryption of the engine does not bind a page to its number (X4), so a program with
//! write access to the file could swap rows of the same shape. Every row therefore carries a MAC under a key derived from the vault identity (HKDF,
//! one label per table), over the db id, the schema version, the table, the row id and EVERY field, each with a type tag and a length. A swapped,
//! forged, foreign or old-schema row does not verify and is a "damaged row" (the caller fails closed). No own primitive: HKDF and HMAC with SHA-256.
//!
//! Honest limit (DESIGN D8, THREATS): a row MAC binds a row to its place and its fields, NOT to a point in time. Putting back an OLDER but valid
//! row or page of the same generation verifies (the vault binds the children of an entry into the entry's MAC, so one replayed child is caught, but a
//! consistent older copy of a whole entry is not), and a consistent rollback of db and `vault.key` together is not caught without a trusted counter.

use std::fmt;

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Refusal, VaultIdentity};

/// Bytes of a row MAC.
pub const MAC_LEN: usize = 32;
const SALT: &[u8] = b"fs-vault-row-mac/1";
type HmacSha256 = Hmac<Sha256>;

/// One field of a row, with the type it has in the table (a null is not an empty text, an integer is not its decimal text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field<'a> {
    /// A NULL column.
    Null,
    /// An integer column.
    Int(i64),
    /// A text column.
    Text(&'a str),
    /// A blob column.
    Blob(&'a [u8]),
}

/// Which row: the db, the schema version of the file, the table and the row id (the primary key, as text).
#[derive(Clone, Copy, Debug)]
pub struct RowRef<'a> {
    /// What names the db of the file: the bytes of the id hash the db carries in its binding row (stable over a rotation of the file key).
    pub db: &'a [u8],
    /// The schema version the row was written under.
    pub schema: u32,
    /// The table name.
    pub table: &'a str,
    /// The primary key of the row.
    pub id: &'a str,
}

/// The MAC key of ONE table. Wiped on drop, never printed.
pub struct RowMacKey(Zeroizing<[u8; 32]>);

impl fmt::Debug for RowMacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RowMacKey(<hidden>)")
    }
}

impl RowMacKey {
    /// Derive the key of `table` from the identity (one label per table: a MAC of one table is no MAC of another).
    ///
    /// # Errors
    /// [`Refusal::Refused`] when the derivation cannot run (never in practice: the output is 32 bytes).
    pub fn derive(identity: &VaultIdentity, table: &str) -> Result<Self, Refusal> {
        let ikm = identity.to_secret_text();
        let hk = Hkdf::<Sha256>::new(Some(SALT), ikm.expose_secret().as_bytes());
        let mut out = Zeroizing::new([0u8; 32]);
        let mut info = b"table:".to_vec();
        info.extend_from_slice(table.as_bytes());
        hk.expand(&info, out.as_mut())
            .map_err(|_| Refusal::Refused)?;
        Ok(Self(out))
    }

    /// The MAC of a row.
    #[must_use]
    pub fn mac(&self, row: &RowRef<'_>, fields: &[Field<'_>]) -> [u8; MAC_LEN] {
        self.keyed(row, fields).finalize().into_bytes().into()
    }

    /// Check a MAC in constant time.
    ///
    /// # Errors
    /// [`Refusal::Refused`], one answer, for a MAC that does not belong to this row and these fields.
    pub fn verify(
        &self,
        row: &RowRef<'_>,
        fields: &[Field<'_>],
        mac: &[u8],
    ) -> Result<(), Refusal> {
        self.keyed(row, fields)
            .verify_slice(mac)
            .map_err(|_| Refusal::Refused)
    }

    fn keyed(&self, row: &RowRef<'_>, fields: &[Field<'_>]) -> HmacSha256 {
        let mut m = <HmacSha256 as KeyInit>::new_from_slice(self.0.as_ref())
            .expect("an HMAC takes a key of any length");
        part(&mut m, row.db);
        m.update(&row.schema.to_be_bytes());
        part(&mut m, row.table.as_bytes());
        part(&mut m, row.id.as_bytes());
        m.update(
            &u64::try_from(fields.len())
                .unwrap_or(u64::MAX)
                .to_be_bytes(),
        );
        for f in fields {
            match f {
                Field::Null => m.update(&[0]),
                Field::Int(v) => {
                    m.update(&[1]);
                    m.update(&v.to_be_bytes());
                }
                Field::Text(t) => {
                    m.update(&[2]);
                    part(&mut m, t.as_bytes());
                }
                Field::Blob(b) => {
                    m.update(&[3]);
                    part(&mut m, b);
                }
            }
        }
        m
    }
}

/// A length-prefixed part (the length first, so two splits of the same bytes are two inputs).
fn part(m: &mut HmacSha256, bytes: &[u8]) {
    m.update(&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
    m.update(bytes);
}
