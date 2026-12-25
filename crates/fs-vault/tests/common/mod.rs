#![allow(dead_code)]
use fs_vault::Verb;
use fs_vault::testing::TestUnsealer;
use fs_vault::testing::spent;
use fs_vault_envelope::NoPerson;
use std::sync::Arc;

use fs_kernel_interfaces::vault::{AccessKinds, VaultSettings};
use fs_kernel_types::CheckedName;
use fs_kernel_types::{BasicValue, PersonArt, PersonRef, Reference, Secret};
use fs_objects::v5::{Clock, Store};
use fs_vault::ValueSeal;
use fs_vault::audit_store::StoreAudit;
use fs_vault::open_record::open_record;
use fs_vault::store_v5::V5Entries;
use fs_vault::testing::RecordingAudit;
use fs_vault::{AccessKind, Create, Kind, Label, NewEntry, VaultCore};

/// The marker that must never show up anywhere.
pub const CANARY: &[u8] = b"CANARY-7f3a9c-do-not-leak";

pub fn me() -> PersonRef {
    PersonRef {
        id: Reference::parse("urn:uuid:0190aaaa-0000-7000-8000-000000000001").unwrap(),
        art: PersonArt::Person,
        abzug: None,
    }
}
pub fn other() -> PersonRef {
    PersonRef {
        id: Reference::parse("urn:uuid:0190bbbb-0000-7000-8000-000000000002").unwrap(),
        art: PersonArt::Person,
        abzug: None,
    }
}
/// The management field of the person (a form field of the management package): the only door that manages entries.
pub fn door() -> AccessKind {
    kinds()
        .parse_spec("person-field", "fs-vaults", "secret")
        .unwrap()
}
/// A runner module whose catalog runs with `api-key` (the person agrees to it with [`agree`]).
pub fn runner() -> AccessKind {
    kinds()
        .parse_spec("runner", "fs-module-broadcast", "")
        .unwrap()
        .resolved(vec![
            fs_kernel_interfaces::vault::EntryKind::parse("api-key").unwrap(),
        ])
}
/// Another runner module, never agreed to.
pub fn stranger() -> AccessKind {
    kinds()
        .parse_spec("runner", "fs-module-stranger", "")
        .unwrap()
        .resolved(vec![
            fs_kernel_interfaces::vault::EntryKind::parse("api-key").unwrap(),
        ])
}
/// A form field of another package: it may input and show once, nothing else.
pub fn plain_field() -> AccessKind {
    kinds()
        .parse_spec("person-field", "fs-broadcast", "stream-key")
        .unwrap()
}
pub fn kinds() -> AccessKinds {
    AccessKinds::standard(VaultSettings::standard())
}
/// The person agrees to the runner (what the person's own surface does with the management field).
pub async fn agree(core: &VaultCore, id: fs_kernel_types::SecretId) {
    core.allow(
        &door(),
        id,
        &runner().name().unwrap().clone(),
        spent(
            Verb::Allow,
            id,
            &door(),
            Some(&runner().name().unwrap().clone()),
        ),
    )
    .await
    .unwrap();
}
pub fn new_entry() -> NewEntry {
    NewEntry {
        kind: Kind::new("api-key").unwrap(),
        label: Label::new("test key").unwrap(),
    }
}
pub fn secret(b: &[u8]) -> Secret<Vec<u8>> {
    Secret::new(b.to_vec())
}
pub fn clock() -> Clock {
    Clock::system()
}

impl Env {
    /// The stored state of one entry, read from the file (not through the core).
    pub async fn store_meta(&self, id: fs_kernel_types::SecretId) -> Option<fs_vault::EntryState> {
        use fs_vault::EntryRepository as _;
        V5Entries::new(self.store.clone(), self.seal.clone())
            .meta(id)
            .await
            .unwrap()
            .map(|m| m.state)
    }
}

pub struct Env {
    pub core: VaultCore,
    pub audit: RecordingAudit,
    pub store: Arc<Store>,
    pub seal: Arc<ValueSeal>,
    pub mirror: Arc<fs_vault::record_mirror::RecordMirror>,
    pub path: std::path::PathBuf,
    pub dir: tempfile::TempDir,
}

pub async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let opened = open_record(
        &path,
        &TestUnsealer,
        &NoPerson,
        1_000,
        Create::May,
        std::time::Duration::from_secs(5),
    )
    .await
    .unwrap();
    let store = opened.store().clone();
    let seal = opened.seal().clone();
    let audit = RecordingAudit::default();
    let mirror = opened.mirror().clone();
    let core = VaultCore::new_holding(
        Box::new(V5Entries::new(store.clone(), seal.clone()).with_mirror(mirror.clone())),
        Box::new(audit.clone()),
        me(),
        clock(),
        opened.into_lock(),
    );
    Env {
        core,
        audit,
        store,
        seal,
        mirror,
        path,
        dir,
    }
}

/// A core whose audit is the real `StoreAudit` of the file.
pub async fn env_store_audit() -> Env {
    let mut e = env().await;
    // The new core replaces the old one, which held the start lock: free it first, then take it again.
    drop(std::mem::replace(
        &mut e.core,
        VaultCore::new(
            Box::new(V5Entries::new(e.store.clone(), e.seal.clone()).with_mirror(e.mirror.clone())),
            Box::new(RecordingAudit::default()),
            me(),
            clock(),
        ),
    ));
    let lock = fs_vault::StartLock::acquire(&e.path, std::time::Duration::from_secs(5))
        .await
        .unwrap();
    e.core = VaultCore::new_holding(
        Box::new(V5Entries::new(e.store.clone(), e.seal.clone()).with_mirror(e.mirror.clone())),
        Box::new(StoreAudit::new(e.store.clone(), e.seal.clone()).with_mirror(e.mirror.clone())),
        me(),
        clock(),
        lock,
    );
    e
}
