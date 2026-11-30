//! Open the vault file, or make it: the one function and its table.
//!
//! Pattern: Template method – the fixed order fetch key, check the file, open encrypted, register the tables; the
//! variants (no file / no key / wrong key / plaintext file) all end in a refusal or a store, never in a silent new key.

use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use fs_objects::v5::Store;

use crate::root_key::{KeyAccount, RootKey, RootKeySource, SourceError, VaultFileKey};
use crate::tables::DOMAIN;

/// Why the vault file did not open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The file exists but the key is not in the source: refused, never a new key over an existing file.
    KeyMissing,
    /// The engine reported a failed decryption: this key does not belong to the file.
    KeyWrong,
    /// The file is a plain (unencrypted) database: refused, never worked on silently.
    Plaintext,
    /// The key source failed.
    Source(SourceError),
    /// The file's existence could not be told (I/O error): never taken as "file missing", never a new key.
    Io(String),
    /// The engine or the file said no for another reason than the key (damaged, locked, short, schema).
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
            Self::Io(_) => "io",
            Self::Store(_) => "store",
        }
    }
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Source(e) => write!(f, "{}: {e}", self.code()),
            Self::Io(m) | Self::Store(m) => write!(f, "{}: {m}", self.code()),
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

/// Only a failed decryption is the key's fault; every other engine message (damaged, short, locked) is `Store`, so
/// no screen may offer "new key" (= data loss) for a file that merely cannot be read now.
fn open_failed(e: &impl std::fmt::Display) -> OpenError {
    let msg = e.to_string();
    if msg.to_lowercase().contains("decryption failed") {
        OpenError::KeyWrong
    } else {
        OpenError::Store(msg)
    }
}

/// The blocking part, off the caller's runtime: a source such as the OS keyring blocks (`zbus` calls `block_on`),
/// which panics on a runtime thread. A plain scoped thread has no runtime and needs no `'static` source.
///
/// Order: is the file there, fetch, make a key only when there is neither file nor key, then claim a new file with
/// `create_new` (an empty file the engine fills; a second creator gets `AlreadyExists`).
fn resolve_key(
    path: &Path,
    account: &KeyAccount,
    source: &dyn RootKeySource,
) -> Result<(bool, RootKey), OpenError> {
    std::thread::scope(|s| {
        s.spawn(|| {
            let exists = path
                .try_exists()
                .map_err(|e| OpenError::Io(e.to_string()))?;
            let key = source.fetch(account).map_err(OpenError::Source)?;
            let key = match (exists, key) {
                (false, None) => source.create(account).map_err(OpenError::Source)?,
                (_, Some(k)) => k,
                (true, None) => return Err(OpenError::KeyMissing),
            };
            if !exists {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)
                    .map_err(|e| OpenError::Io(e.to_string()))?;
            }
            Ok((exists, key))
        })
        .join()
        .unwrap_or_else(|_| Err(OpenError::Store("key source panicked".into())))
    })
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
    let lock_path = {
        let mut n = path.as_os_str().to_owned();
        n.push(".lock");
        std::path::PathBuf::from(n)
    };
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(|e| OpenError::Io(e.to_string()))?;
    let mut lock = fd_lock::RwLock::new(lock_file);
    // One start at a time per vault file; polled, so a waiting start never blocks the runtime.
    let _held = loop {
        match lock.try_write() {
            Ok(g) => break g,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            Err(e) => return Err(OpenError::Io(e.to_string())),
        }
    };
    let (exists, key) = resolve_key(path, account, source)?;
    if exists && is_plaintext(path) {
        return Err(OpenError::Plaintext);
    }
    let name = path
        .to_str()
        .ok_or_else(|| OpenError::Store("path is not text".into()))?;
    let keys = VaultFileKey::new(key);
    let store = Store::open_encrypted(name, now, &keys, "vault")
        .await
        .map_err(|e| open_failed(&e))?;
    store
        .register_domain(&DOMAIN, now)
        .await
        .map_err(|e| OpenError::Store(e.to_string()))?;
    Ok(Arc::new(store))
}
