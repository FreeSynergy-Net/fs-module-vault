//! P3d-2b: in a hardened process management is composed over a way that proves knowledge, and only there. Anything else leaves it ABSENT.
//!
//! Pattern: Integration test over `open_connections` with the real passphrase way (floor work factor) and a scripted person.

use std::sync::Arc;

use fs_types::{BasicValue, PersonArt, PersonRef, Reference};
use fs_vault::KeyAccount;
use fs_vault::testing::{MemoryKeySource, TestUnsealer};
use fs_vault_envelope::NoPerson;
use fs_vault_keyring::kit::ScriptedAsk;
use fs_vault_keyring::{PassphraseUnsealer, WorkFactor};
use fs_vault_service::{
    ConsentLimits, ManagementKit, VaultFile, harden_process, open_connections, prompt_texts,
};

fn me() -> PersonRef {
    PersonRef {
        id: Reference::parse("urn:uuid:0190aaaa-0000-7000-8000-000000000001").unwrap(),
        art: PersonArt::Person,
        abzug: None,
    }
}

fn kit() -> ManagementKit {
    ManagementKit {
        unsealer: Arc::new(PassphraseUnsealer::new(WorkFactor::floor())),
        ask: Arc::new(ScriptedAsk::new("right-pass")),
        words: Arc::new(prompt_texts::parse_words(prompt_texts::SHIPPED).unwrap()),
        limits: ConsentLimits::standard(),
    }
}

fn account() -> KeyAccount {
    KeyAccount::of("urn:uuid:0190aaaa-0000-7000-8000-000000000001")
}

#[tokio::test(flavor = "current_thread")]
async fn management_exists_over_a_way_that_proves_knowledge_and_not_over_one_that_proves_nothing() {
    harden_process().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let way = PassphraseUnsealer::new(WorkFactor::floor());
    let ask = ScriptedAsk::new("right-pass");
    let made = open_connections(
        &VaultFile::standard(&path),
        me(),
        &account(),
        &keys,
        &way,
        &ask,
        Some(kit()),
    )
    .await
    .unwrap();
    assert!(
        made.has_management(),
        "hardened, the passphrase way: present"
    );
    drop(made);
    // A way that proves nothing (the OS keyring) gets no management, and no kit means none.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let way = TestUnsealer;
    let made = open_connections(
        &VaultFile::standard(&path),
        me(),
        &account(),
        &keys,
        &way,
        &NoPerson,
        Some(ManagementKit {
            unsealer: Arc::new(TestUnsealer),
            ..kit()
        }),
    )
    .await
    .unwrap();
    assert!(!made.has_management(), "the way proves nothing: absent");
    drop(made);
    let none = open_connections(
        &VaultFile::chosen(&path),
        me(),
        &account(),
        &keys,
        &way,
        &NoPerson,
        None,
    )
    .await
    .unwrap();
    assert!(!none.has_management(), "no kit: absent");
}
