//! Pattern: Repository – [`DirShelf`], the rows of ONE signing-key entry of a TEST vault in a folder (feature `testkeys`, never in a
//! program build): the file `signing-key.entry` holds the entry id, its write, the fingerprint, the label and the two sealed parts
//! as hex. The real store is the vault file of the service (a card).
//!
//! # Guarantees
//! 1. The file holds only ciphertext and public data (the sealed parts are the age envelope's bytes); a test vault has one key, and
//!    a second `put` is refused (the file is created new, never overwritten).
//! 2. A file of another shape, a damaged hex digit or another entry gives no row (`get` answers `None`).
//! 3. File access is plain `std::fs`, the same on Linux and Windows.

use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::PathBuf;

use fs_core_value::ObjectId;
use fs_vault_envelope::{EntryVersion, Sealed, WrappedKey};

use crate::{EntryRef, SealedRow, ShelfRefused, ShelfRow, SigningKeyShelf};

/// The name of the entry file in the folder of a test vault.
pub const ENTRY_FILE: &str = "signing-key.entry";
const MAGIC: &str = "fs-vault-test-entry 1";

/// The one signing-key entry of a test vault, in a folder.
#[derive(Clone, Debug)]
pub struct DirShelf {
    dir: PathBuf,
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, b| {
            let _ = write!(text, "{b:02x}");
            text
        })
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

/// What the entry file says.
struct Stored {
    entry: EntryRef,
    fingerprint: String,
    row: SealedRow,
}

fn parse(text: &str) -> Option<Stored> {
    let mut lines = text.lines();
    if lines.next()? != MAGIC {
        return None;
    }
    let mut field = |name: &str| {
        lines
            .next()
            .and_then(|line| line.strip_prefix(name))
            .and_then(|rest| rest.strip_prefix(' '))
            .map(str::to_owned)
    };
    let id: ObjectId = field("id")?.parse().ok()?;
    let version = EntryVersion::new(field("version")?.parse().ok()?);
    let fingerprint = field("fingerprint")?;
    let _label = field("label")?;
    let wrapped = WrappedKey::from_bytes(unhex(&field("wrapped")?)?);
    let sealed = Sealed::from_bytes(unhex(&field("sealed")?)?);
    Some(Stored {
        entry: EntryRef::new(id, version),
        fingerprint,
        row: SealedRow { wrapped, sealed },
    })
}

impl DirShelf {
    /// The shelf in `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn file(&self) -> PathBuf {
        self.dir.join(ENTRY_FILE)
    }

    fn read(&self) -> Option<Stored> {
        parse(&std::fs::read_to_string(self.file()).ok()?)
    }

    /// The stored entry and the fingerprint of its key; `None` when the folder holds no (readable) entry.
    #[must_use]
    pub fn stored(&self) -> Option<(EntryRef, String)> {
        self.read().map(|stored| (stored.entry, stored.fingerprint))
    }
}

impl SigningKeyShelf for DirShelf {
    fn new_id(&self) -> Result<ObjectId, ShelfRefused> {
        let mut bytes: [u8; 16] = rand::random();
        bytes[6] = 0x70 | (bytes[6] & 0x0f);
        bytes[8] = 0x80 | (bytes[8] & 0x3f);
        ObjectId::from_bytes(bytes).map_err(|_| ShelfRefused)
    }

    fn put(&self, row: ShelfRow) -> Result<(), ShelfRefused> {
        let label = row.label.as_str().replace(['\n', '\r'], " ");
        let text = format!(
            "{MAGIC}\nid {}\nversion {}\nfingerprint {}\nlabel {label}\nwrapped {}\nsealed {}\n",
            row.entry.id(),
            row.entry.version().get(),
            row.fingerprint,
            hex(row.row.wrapped.as_bytes()),
            hex(row.row.sealed.as_bytes()),
        );
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.file())
            .map_err(|_| ShelfRefused)?;
        file.write_all(text.as_bytes()).map_err(|_| ShelfRefused)
    }

    fn get(&self, entry: &EntryRef) -> Option<SealedRow> {
        self.read()
            .filter(|stored| stored.entry == *entry)
            .map(|stored| stored.row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_reads_back_and_a_bad_digit_is_none() {
        assert_eq!(
            unhex(&hex(&[0, 1, 0xab, 0xff])),
            Some(vec![0, 1, 0xab, 0xff])
        );
        assert_eq!(unhex("0g"), None);
        assert_eq!(unhex("abc"), None);
        assert!(parse("another file\n").is_none());
    }
}
