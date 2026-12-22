//! P3d-2b: in a process that is not hardened management is ABSENT (those verbs are refused), never open.
//!
//! Pattern: Integration test over `open_connections` with the real passphrase way (floor work factor) and a scripted person.

use std::rc::Rc;
use std::sync::Arc;

use fs_kernel_types::{BasicValue, PersonArt, PersonRef, Reference};
use fs_vault::KeyAccount;
use fs_vault::testing::MemoryKeySource;
use fs_vault_keyring::kit::ScriptedAsk;
use fs_vault_keyring::{PassphraseUnsealer, WorkFactor};
use fs_vault_service::{
    Composition, ConsentLimits, Facts, FactsLook, ManagementKit, VaultFile, is_hardened,
    open_connections, prompt_texts,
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
async fn management_exists_only_in_a_hardened_process_over_a_way_that_proves_knowledge() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let way = PassphraseUnsealer::new(WorkFactor::floor());
    let ask = ScriptedAsk::new("right-pass");
    // This test process is dumpable until it hardens itself: management is absent, and says so.
    assert!(!is_hardened(), "precondition");
    let before = open_connections(
        &VaultFile::standard(&path),
        me(),
        &account(),
        &keys,
        &way,
        &ask,
        Composition {
            management: Some(kit()),
            catalog: Rc::new(FactsLook::new(Facts::none())),
        },
    )
    .await
    .unwrap();
    assert!(!before.has_management(), "not hardened: absent");
    drop(before);
}
