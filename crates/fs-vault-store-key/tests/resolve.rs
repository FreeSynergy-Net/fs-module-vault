//! The rows of the store key: what the adapter does with what the vault answers (a rigged vault, no socket).

use std::cell::Cell;

use async_trait::async_trait;
use fs_kernel_interfaces::object::Stamped;
use fs_kernel_interfaces::vault::conformance::{Sender, sender_stamp};
use fs_kernel_interfaces::vault::{
    AccessName, EntryMeta, Lease, LeaseSource, NewEntry, Purpose, SecretField, VaultAccess,
    VaultDenied, VaultReason,
};
use fs_kernel_types::{ObjectId, Secret, SecretId, Utc};
use fs_objects::KeyProvider;
use fs_vault_store_key::{StoreKeyError, StoreName, resolve};

/// What the rigged vault answers to a lease.
enum Answer {
    Key(Vec<u8>),
    Refuse(VaultReason),
}

struct Rig {
    answer: Answer,
    leases: Cell<u32>,
    last_purpose: Cell<Option<String>>,
}

struct Source(Vec<u8>);

#[async_trait(?Send)]
impl LeaseSource for Source {
    async fn material(self: Box<Self>) -> Result<Secret<Vec<u8>>, VaultDenied> {
        Ok(Secret::new(self.0))
    }
    fn release(&mut self) {}
}

fn no<T>() -> Result<T, VaultDenied> {
    Err(VaultDenied::no_access())
}

#[async_trait(?Send)]
impl VaultAccess for Rig {
    async fn lease(
        &self,
        _id: &SecretId,
        purpose: &Purpose,
        _stamped: &Stamped,
    ) -> Result<Lease, VaultDenied> {
        self.leases.set(self.leases.get() + 1);
        self.last_purpose.set(Some(format!("{purpose:?}")));
        match &self.answer {
            Answer::Key(bytes) => Ok(Lease::from_source(Box::new(Source(bytes.clone())))),
            Answer::Refuse(reason) => Err(VaultDenied::because(*reason)),
        }
    }
    async fn show_once(&self, _: &SecretId, _: &Stamped) -> Result<Secret<Vec<u8>>, VaultDenied> {
        no()
    }
    async fn input(&self, _: &NewEntry, _: &Stamped) -> Result<SecretField, VaultDenied> {
        no()
    }
    async fn generate(&self, _: &NewEntry, _: u16, _: &Stamped) -> Result<SecretId, VaultDenied> {
        no()
    }
    async fn rotate(&self, _: &SecretId, _: &Stamped) -> Result<SecretField, VaultDenied> {
        no()
    }
    async fn confirm(&self, _: &SecretId, _: &Stamped) -> Result<(), VaultDenied> {
        no()
    }
    async fn cancel_rotate(&self, _: &SecretId, _: &Stamped) -> Result<(), VaultDenied> {
        no()
    }
    async fn disable(&self, _: &SecretId, _: &Stamped) -> Result<(), VaultDenied> {
        no()
    }
    async fn enable(&self, _: &SecretId, _: &Stamped) -> Result<(), VaultDenied> {
        no()
    }
    async fn forget(&self, _: &SecretId, _: &Stamped) -> Result<(), VaultDenied> {
        no()
    }
    async fn meta(&self, _: &SecretId, _: &Stamped) -> Result<EntryMeta, VaultDenied> {
        no()
    }
    async fn list(&self, _: &Stamped) -> Result<Vec<EntryMeta>, VaultDenied> {
        no()
    }
    async fn allow(&self, _: &SecretId, _: &AccessName, _: &Stamped) -> Result<(), VaultDenied> {
        no()
    }
}

fn entry_id(n: u8) -> SecretId {
    SecretId::new(ObjectId([n; 16]))
}

fn rig(answer: Answer) -> Rig {
    Rig {
        answer,
        leases: Cell::new(0),
        last_purpose: Cell::new(None),
    }
}

fn survey() -> StoreName {
    StoreName::parse("survey").expect("a name")
}

fn stamp() -> Stamped {
    sender_stamp(Sender::Run, Utc::from_millis(0))
}

#[tokio::test(flavor = "current_thread")]
async fn a_lease_gives_the_key_for_its_own_store_only() {
    let vault = rig(Answer::Key(vec![7; 32]));
    let key = resolve(&vault, &entry_id(1), survey(), &stamp())
        .await
        .expect("a key");
    assert!(key.key_for("survey").is_ok(), "the own store gets its key");
    assert!(
        key.key_for("other").is_err(),
        "a key answers for its own store only"
    );
    assert_eq!(vault.leases.get(), 1, "one lease, no second ask");
}

#[tokio::test(flavor = "current_thread")]
async fn the_lease_is_asked_for_the_purpose_store_key() {
    let vault = rig(Answer::Key(vec![1; 32]));
    resolve(&vault, &entry_id(1), survey(), &stamp())
        .await
        .expect("a key");
    let purpose = vault.last_purpose.take().expect("a purpose");
    assert!(purpose.contains("store-key"), "{purpose}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_refused_lease_leaves_the_store_closed_for_every_reason() {
    for reason in [VaultReason::Locked, VaultReason::LeaseUsed] {
        let vault = rig(Answer::Refuse(reason));
        let got = resolve(&vault, &entry_id(1), survey(), &stamp()).await;
        assert!(matches!(got, Err(StoreKeyError::Denied(_))), "{reason:?}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_value_that_is_no_key_is_refused() {
    for bytes in [vec![], vec![1; 31], vec![1; 33]] {
        let vault = rig(Answer::Key(bytes));
        let got = resolve(&vault, &entry_id(1), survey(), &stamp()).await;
        assert!(matches!(got, Err(StoreKeyError::NotAKey)));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_key_never_shows_in_debug_or_in_an_error() {
    let vault = rig(Answer::Key(vec![0xAB; 32]));
    let key = resolve(&vault, &entry_id(1), survey(), &stamp())
        .await
        .expect("a key");
    let shown = format!("{key:?}");
    assert!(
        shown.contains("redacted")
            && !shown.contains("171")
            && !shown.to_lowercase().contains("ab, ab")
    );
    let wrong = key.key_for("other").expect_err("refused");
    assert!(!format!("{wrong}").contains("171"));
}

#[test]
fn an_empty_store_name_is_no_name() {
    assert!(StoreName::parse("  ").is_none());
}
