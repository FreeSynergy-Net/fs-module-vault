//! Finding or making the key of the vault file, off the caller's runtime.
//!
//! Pattern: Template step of the open (one order: is the file there, fetch, make a key only when allowed and needed, claim a new file).

use std::path::Path;

use crate::create::Create;
use crate::open::OpenError;
use crate::root_key::{KeyAccount, RootKey, RootKeySource};

/// The blocking part, off the caller's runtime: a source such as the OS keyring blocks (`zbus` calls `block_on`),
/// which panics on a runtime thread. A plain scoped thread has no runtime and needs no `'static` source.
///
/// Order: is the file there, fetch, make a key only when there is neither file nor key, then claim a new file with
/// `create_new` (an empty file the engine fills; a second creator gets `AlreadyExists`).
pub(crate) fn resolve_key(
    path: &Path,
    account: &KeyAccount,
    source: &dyn RootKeySource,
    create: Create,
) -> Result<(bool, RootKey), OpenError> {
    std::thread::scope(|s| {
        s.spawn(|| {
            let exists = path
                .try_exists()
                .map_err(|e| OpenError::Io(e.to_string()))?;
            if !exists && create == Create::Never {
                return Err(OpenError::Missing);
            }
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
