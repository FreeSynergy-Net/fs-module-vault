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

/// A way for tests of the core: it proves nothing and "seals" the identity as plain text. Never a real way; the real
/// ones (passphrase, keyring) live in `fs-vault-keyring` and are tested there.
///
/// Pattern: Test double (Null Object) of `Unsealer`.
#[derive(Clone, Copy, Debug, Default)]
pub struct TestUnsealer;

impl fs_vault_envelope::Keyed for TestUnsealer {
    fn key(&self) -> &'static str {
        "test"
    }
}

impl fs_vault_envelope::Unsealer for TestUnsealer {
    fn proves(&self) -> fs_vault_envelope::Proof {
        fs_vault_envelope::Proof::Nothing
    }
    fn seal(
        &self,
        identity: &fs_vault_envelope::VaultIdentity,
        _ask: &dyn fs_vault_envelope::Ask,
    ) -> Result<fs_vault_envelope::SealedIdentity, fs_vault_envelope::UnsealRefusal> {
        Ok(fs_vault_envelope::SealedIdentity::from_bytes(
            identity
                .to_secret_text()
                .expose_secret()
                .as_bytes()
                .to_vec(),
        ))
    }
    fn unseal(
        &self,
        sealed: &fs_vault_envelope::SealedIdentity,
        _ask: &dyn fs_vault_envelope::Ask,
    ) -> Result<fs_vault_envelope::VaultIdentity, fs_vault_envelope::UnsealRefusal> {
        let text = String::from_utf8(sealed.as_bytes().to_vec())
            .map_err(|_| fs_vault_envelope::UnsealRefusal::Refused)?;
        fs_vault_envelope::VaultIdentity::parse(&fs_kernel_types::Secret::new(text))
            .ok_or(fs_vault_envelope::UnsealRefusal::Refused)
    }
}

/// A proof that counted for `verb` on `id`: for `target` (the door given consent) when there is one, else for the asking `door`. Only for
/// tests of the core, which do not ask a person.
///
/// A door without a name gets a made-up name here (it is refused before any proof matters).
///
/// # Panics
/// Never: the made-up name is a valid door name.
#[must_use]
pub fn spent(
    verb: crate::Verb,
    id: fs_kernel_types::SecretId,
    door: &crate::AccessKind,
    target: Option<&crate::AccessName>,
) -> crate::Spent {
    let name = target
        .or_else(|| door.name())
        .cloned()
        .unwrap_or_else(|| crate::consent_name("runner:no-door").expect("a valid door name"));
    crate::Spent::for_tests(verb, Some(id), name)
}

/// A seal over a NEW identity and that identity sealed by `unsealer`: what a rotation of the identity hands to the copy (nothing is stored).
///
/// # Errors
/// `Unseal` when the way refuses.
pub fn new_seal(
    unsealer: &dyn fs_vault_envelope::Unsealer,
    ask: &dyn fs_vault_envelope::Ask,
) -> Result<(crate::ValueSeal, fs_vault_envelope::SealedIdentity), crate::OpenError> {
    let seal = crate::ValueSeal::generate();
    let sealed = seal.seal_identity(unsealer, ask)?;
    Ok((seal, sealed))
}
