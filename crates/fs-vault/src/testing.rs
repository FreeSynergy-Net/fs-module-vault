//! Test sources (feature `testing`): never compiled into the service binary.
//!
//! Pattern: Strategy (test variants) – a key in memory, an audit that records lines, an audit that fails.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::audit::{AuditError, AuditEvent, AuditLog};
use crate::root_key::{KeyAccount, RootKey, RootKeySource, SourceError};

/// A key source in memory; `locked` makes every call fail like a locked keyring.
#[derive(Default)]
pub struct MemoryKeySource {
    keys: Mutex<HashMap<(String, String), Vec<u8>>>,
    locked: Mutex<bool>,
}

impl MemoryKeySource {
    /// Empty.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Store a given key (a test of the wrong key).
    ///
    /// # Panics
    /// When the mutex is poisoned.
    pub fn put(&self, a: &KeyAccount, bytes: Vec<u8>) {
        self.keys
            .lock()
            .unwrap()
            .insert((a.service.clone(), a.user.clone()), bytes);
    }
    /// Lock or unlock.
    ///
    /// # Panics
    /// When the mutex is poisoned.
    pub fn set_locked(&self, v: bool) {
        *self.locked.lock().unwrap() = v;
    }
    fn check(&self) -> Result<(), SourceError> {
        if *self.locked.lock().unwrap() {
            Err(SourceError::Unavailable("locked".into()))
        } else {
            Ok(())
        }
    }
}

impl RootKeySource for MemoryKeySource {
    fn name(&self) -> &'static str {
        "memory"
    }
    fn fetch(&self, a: &KeyAccount) -> Result<Option<RootKey>, SourceError> {
        self.check()?;
        let k = self
            .keys
            .lock()
            .unwrap()
            .get(&(a.service.clone(), a.user.clone()))
            .cloned();
        k.map(RootKey::from_bytes).transpose()
    }
    fn create(&self, a: &KeyAccount) -> Result<RootKey, SourceError> {
        self.check()?;
        let key = RootKey::random()?;
        let mut m = self.keys.lock().unwrap();
        if m.contains_key(&(a.service.clone(), a.user.clone())) {
            return Err(SourceError::AlreadyStored);
        }
        m.insert((a.service.clone(), a.user.clone()), key.expose().to_vec());
        Ok(key)
    }
}

/// An audit that keeps the lines; `fail` makes it refuse (the log is "down").
#[derive(Clone, Default)]
pub struct RecordingAudit {
    /// The lines so far.
    pub lines: Rc<RefCell<Vec<AuditEvent>>>,
    /// While true, `before` fails.
    pub fail: Rc<RefCell<bool>>,
}

#[async_trait(?Send)]
impl AuditLog for RecordingAudit {
    async fn before(&self, e: &AuditEvent) -> Result<(), AuditError> {
        if *self.fail.borrow() {
            return Err(AuditError("down".into()));
        }
        self.lines.borrow_mut().push(e.clone());
        Ok(())
    }
}
