//! Test sources (feature `testing`): never compiled into the service binary.
//!
//! Pattern: Strategy (test variants) – a key in memory, an audit that records lines, an audit that fails.

use std::cell::RefCell;
use std::rc::Rc;

use async_trait::async_trait;

use crate::audit::{AuditError, AuditEvent, AuditLog};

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

/// Give a store that a test made by hand the binding row of a new db (the row MACs are bound to it).
///
/// # Panics
/// When the OS gives no randomness or the row cannot be written.
pub async fn bind_for_tests(store: &fs_objects::v5::Store) {
    let binding = fs_vault_envelope::DbBinding::fresh().expect("randomness");
    crate::db_binding::write(store, binding)
        .await
        .expect("binding row");
}

/// Write the row MACs of ONE entry as its rows are now: a test that changes a row on purpose (to prove a lower layer) calls this, so the MAC layer
/// does not answer first. Never in the service binary.
///
/// # Panics
/// When the rows cannot be sealed.
pub async fn reseal_for_tests(
    store: &fs_objects::v5::Store,
    seal: &crate::seal::ValueSeal,
    entry: &str,
) {
    let c = store.begin().await.expect("begin");
    let r = crate::row_guard::RowGuard::of(&c, seal).await;
    let r = match r {
        Ok(g) => g.seal(&c, entry).await,
        Err(e) => Err(e),
    };
    let ok = r.is_ok();
    let _ = c
        .finish(if ok {
            Ok(())
        } else {
            Err(fs_objects::v5::Error::Unavailable(String::new()))
        })
        .await;
    assert!(ok, "reseal");
}

/// The counter row (count 0) of a db that a test made by hand (registered store, binding row written): a file made by `open_record` has it already.
///
/// # Panics
/// Never in a test that passes a registered store with a binding row.
pub async fn counter_row(store: &fs_objects::v5::Store, seal: &crate::ValueSeal) {
    let c = store.begin().await.expect("begin");
    let r = async {
        let guard = crate::row_guard::RowGuard::of(&c, seal).await?;
        guard.counter_init(&c, 0).await
    }
    .await;
    c.finish(r.map_err(|_| fs_objects::v5::Error::Unavailable(String::new())))
        .await
        .expect("counter row");
}

/// Put the count of an open file at `writes` (a counted write, MAC made again): a test of the end of the range or of a long life.
///
/// # Panics
/// Never in a test that passes an open file made by `open_record`.
pub async fn counter_set(store: &fs_objects::v5::Store, seal: &crate::ValueSeal, writes: u64) {
    let c = store.begin().await.expect("begin");
    let r = async {
        let guard = crate::row_guard::RowGuard::of(&c, seal).await?;
        guard.counter_set(&c, writes).await
    }
    .await;
    c.finish(r.map_err(|_| fs_objects::v5::Error::Unavailable(String::new())))
        .await
        .expect("counter set");
}
