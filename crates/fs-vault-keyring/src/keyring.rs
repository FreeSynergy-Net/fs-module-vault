//! The adapter itself: `fetch` and `create` over one keyring-core `Entry`.
//!
//! Pattern: Adapter – keyring-core with the store of the system behind `RootKeySource`; exactly ONE entry per person and
//! device (the key of the vault file).

use std::sync::Arc;

use fs_kernel_types::Secret;
use fs_vault::root_key::SourceError;
use fs_vault::{KeyAccount, RootKey, RootKeySource};
use keyring_core::{CredentialStore, Entry, Error};

/// Pattern: Adapter (keyring-core with the store of the system behind `RootKeySource`; exactly ONE entry per person
/// and device, the key of the vault file) plus RAII guard on the store: the store is released on a thread of its
/// own that has no async runtime, because the zbus proxies inside it call `block_on` when they drop and that panics
/// on a runtime thread ("Cannot start a runtime from within a runtime", then "panic in a destructor", abort).
/// The store is explicit (no global default store: the vault must not depend on what another crate in the process set).
pub struct OsKeyring {
    /// Always `Some` until `drop` takes it.
    store: Option<Arc<CredentialStore>>,
}

impl Drop for OsKeyring {
    /// Releases the store on a fresh thread and waits for it. A panic there is caught by the thread and never
    /// reaches the caller, so dropping on a Tokio worker or a current-thread runtime cannot abort the process.
    fn drop(&mut self) {
        let Some(store) = self.store.take() else {
            return;
        };
        // The store sits in a shared slot so that the fallback can still reach it when `spawn` fails.
        let slot = Arc::new(std::sync::Mutex::new(Some(store)));
        let in_thread = Arc::clone(&slot);
        let spawned = std::thread::Builder::new()
            .name("fs-vault-keyring-drop".into())
            .spawn(move || drop(in_thread.lock().ok().and_then(|mut g| g.take())));
        if let Ok(h) = spawned {
            let _ = h.join(); // Err = the drop panicked in the thread: swallowed on purpose
        } else {
            // No thread available: drop here, but never let a panic leave the destructor.
            let taken = slot.lock().ok().and_then(|mut g| g.take());
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(taken)));
        }
    }
}

impl OsKeyring {
    /// The keyring of this system.
    ///
    /// # Errors
    /// `Unavailable` when there is no store for this system or it cannot be reached (for example no session bus).
    pub fn new() -> Result<Self, SourceError> {
        Self::with_store(system_store()?)
    }

    /// Any keyring-core store (the tests give the mock store here).
    ///
    /// # Errors
    /// Never today; kept so a store that needs a check can refuse.
    #[allow(clippy::unnecessary_wraps)]
    pub fn with_store(store: Arc<CredentialStore>) -> Result<Self, SourceError> {
        Ok(Self { store: Some(store) })
    }

    fn store(&self) -> &Arc<CredentialStore> {
        self.store.as_ref().expect("store is present until drop")
    }

    /// The bytes stored under `a`, `None` when there is no entry (any other failure, a locked store included, is an error).
    /// The bytes go into a wiping `Secret` at once; what they mean is the caller's business.
    ///
    /// # Errors
    /// `Unavailable` with a fixed text.
    pub fn get_bytes(&self, a: &KeyAccount) -> Result<Option<Secret<Vec<u8>>>, SourceError> {
        match self.entry(a)?.get_secret() {
            Ok(bytes) => Ok(Some(Secret::new(bytes))),
            Err(Error::NoEntry) => Ok(None),
            Err(e) => Err(map_err(&e)),
        }
    }

    /// Stores `bytes` under `a`; refuses when an entry exists (never overwritten, same rule as `create`).
    ///
    /// # Errors
    /// `AlreadyStored` or `Unavailable`.
    pub fn put_bytes(&self, a: &KeyAccount, bytes: &Secret<Vec<u8>>) -> Result<(), SourceError> {
        let entry = self.entry(a)?;
        match entry.get_secret() {
            Ok(old) => {
                drop(Secret::new(old));
                return Err(SourceError::AlreadyStored);
            }
            Err(Error::NoEntry) => {}
            Err(e) => return Err(map_err(&e)),
        }
        entry
            .set_secret(bytes.expose_secret())
            .map_err(|e| map_err(&e))
    }

    fn entry(&self, a: &KeyAccount) -> Result<Entry, SourceError> {
        Entry::new_in_store(self.store(), &a.service, &a.user).map_err(|e| map_err(&e))
    }
}

/// Fixed texts by kind of failure: the text of the store is never copied, so nothing of a key can come along.
fn map_err(e: &Error) -> SourceError {
    SourceError::Unavailable(
        match e {
            Error::NoStorageAccess(_) => "keyring is locked or not reachable",
            Error::PlatformFailure(_) => "keyring failed",
            Error::Ambiguous(_) => "more than one keyring entry matches",
            Error::NoEntry => "keyring entry is missing",
            _ => "keyring refused",
        }
        .into(),
    )
}

/// The bytes go into a `Secret` at once; a wrong length is wiped when the `Secret` drops.
fn to_key(bytes: Vec<u8>) -> Result<RootKey, SourceError> {
    let s = Secret::new(bytes);
    if s.expose_secret().len() != 32 {
        return Err(SourceError::Malformed);
    }
    RootKey::from_bytes(s.expose_secret().clone())
}

impl RootKeySource for OsKeyring {
    fn name(&self) -> &'static str {
        "os-keyring"
    }

    /// `NoEntry` is "no key yet" (`Ok(None)`); every other failure, a locked store included, is an error.
    fn fetch(&self, a: &KeyAccount) -> Result<Option<RootKey>, SourceError> {
        match self.entry(a)?.get_secret() {
            Ok(bytes) => to_key(bytes).map(Some),
            Err(Error::NoEntry) => Ok(None),
            Err(e) => Err(map_err(&e)),
        }
    }

    /// Refuses when an entry exists (check, then write: keyring-core has no "create only" call, so two writers at the
    /// very same moment are not excluded; the vault runs once per person and device).
    fn create(&self, a: &KeyAccount) -> Result<RootKey, SourceError> {
        let entry = self.entry(a)?;
        match entry.get_secret() {
            Ok(bytes) => {
                drop(Secret::new(bytes));
                return Err(SourceError::AlreadyStored);
            }
            Err(Error::NoEntry) => {}
            Err(e) => return Err(map_err(&e)),
        }
        let key = RootKey::random()?;
        entry.set_secret(key.expose()).map_err(|e| map_err(&e))?;
        Ok(key)
    }
}

#[cfg(target_os = "linux")]
fn system_store() -> Result<Arc<CredentialStore>, SourceError> {
    crate::linux::store()
}
#[cfg(windows)]
fn system_store() -> Result<Arc<CredentialStore>, SourceError> {
    crate::windows::store()
}
#[cfg(not(any(target_os = "linux", windows)))]
fn system_store() -> Result<Arc<CredentialStore>, SourceError> {
    Err(SourceError::Unavailable(
        "no keyring store for this system (stage 1: Linux, Windows)".into(),
    ))
}
