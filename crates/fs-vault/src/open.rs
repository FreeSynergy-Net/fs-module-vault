//! Open the vault file, or make it: the one function and its table.
//!
//! Pattern: Template method – the fixed order fetch key, check the file, open encrypted, register the tables; the
//! variants (no file / no key / wrong key / plaintext file) all end in a refusal or a store, never in a silent new key.

use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use fs_objects::v5::Store;

use crate::root_key::{KeyAccount, RootKeySource, SourceError, VaultFileKey};
use crate::tables::DOMAIN;

/// Why the vault file did not open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The file exists but the key is not in the source: refused, never a new key over an existing file.
    KeyMissing,
    /// The file is not readable with this key.
    KeyWrong,
    /// The file is a plain (unencrypted) database: refused, never worked on silently.
    Plaintext,
    /// The key source failed.
    Source(SourceError),
    /// The engine or the file said no.
    Store(String),
}

impl OpenError {
    /// The stable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::KeyMissing => "key-missing",
            Self::KeyWrong => "key-wrong",
            Self::Plaintext => "file-not-encrypted",
            Self::Source(_) => "key-source",
            Self::Store(_) => "store",
        }
    }
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Source(e) => write!(f, "{}: {e}", self.code()),
            Self::Store(m) => write!(f, "{}: {m}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for OpenError {}

/// The first 16 bytes of every plain `SQLite` file.
const PLAIN_HEADER: &[u8; 16] = b"SQLite format 3\0";

fn is_plaintext(path: &Path) -> bool {
    let mut head = [0_u8; 16];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok()
        && &head == PLAIN_HEADER
}

/// | file | key in the source | result |
/// |---|---|---|
/// | missing | missing | `create`, new encrypted file |
/// | missing | there | use it, new file |
/// | there | missing | `KeyMissing` |
/// | there, plain | there | `Plaintext` |
/// | there | there, wrong | `KeyWrong` |
/// | there | there | open |
///
/// # Errors
/// [`OpenError`].
pub async fn open_or_init(
    path: &Path,
    account: &KeyAccount,
    source: &dyn RootKeySource,
    now: i64,
) -> Result<Arc<Store>, OpenError> {
    let exists = path.exists();
    let key = source.fetch(account).map_err(OpenError::Source)?;
    let key = match (exists, key) {
        (false, None) => source.create(account).map_err(OpenError::Source)?,
        (_, Some(k)) => k,
        (true, None) => return Err(OpenError::KeyMissing),
    };
    if exists && is_plaintext(path) {
        return Err(OpenError::Plaintext);
    }
    let name = path
        .to_str()
        .ok_or_else(|| OpenError::Store("path is not text".into()))?;
    let keys = VaultFileKey::new(key);
    let wrong = |e: &dyn std::fmt::Display| {
        if exists {
            OpenError::KeyWrong
        } else {
            OpenError::Store(e.to_string())
        }
    };
    let store = Store::open_encrypted(name, now, &keys, "vault")
        .await
        .map_err(|e| wrong(&e))?;
    store
        .register_domain(&DOMAIN, now)
        .await
        .map_err(|e| wrong(&e))?;
    Ok(Arc::new(store))
}
