//! Starting the service: a vault file is made only at the default place; a chosen place that holds no file is refused, and nothing is
//! created there (a same-user program must not be able to move the vault and make the person type secrets into an empty one).
//!
//! Pattern: Mutation test - the rows run against `open_connections`, and the file system says whether anything was made.

use fs_types::{BasicValue, PersonArt, PersonRef, Reference};
use fs_vault::KeyAccount;
use fs_vault::testing::{MemoryKeySource, TestUnsealer};
use fs_vault_envelope::NoPerson;
use fs_vault_service::{Composition, Facts, FactsLook, VaultFile, open_connections};
use std::rc::Rc;

fn me() -> PersonRef {
    PersonRef {
        id: Reference::parse("urn:uuid:0190aaaa-0000-7000-8000-000000000001").unwrap(),
        art: PersonArt::Person,
        abzug: None,
    }
}

fn account() -> KeyAccount {
    KeyAccount::of("urn:uuid:0190aaaa-0000-7000-8000-000000000001")
}

#[tokio::test(flavor = "current_thread")]
async fn a_chosen_place_without_a_file_is_refused_and_nothing_is_made() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("moved.db");
    let file = VaultFile::chosen(&path);
    let refused = open_connections(
        &file,
        me(),
        &account(),
        &MemoryKeySource::new(),
        &TestUnsealer,
        &NoPerson,
        Composition {
            management: None,
            catalog: Rc::new(FactsLook::new(Facts::none())),
        },
    )
    .await;
    let error = refused.err().expect("refused");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert!(
        !path.exists() && std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "no vault, no lock file, nothing is made at a chosen place"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn the_default_place_makes_a_new_vault_and_a_chosen_place_opens_it_again() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let first = open_connections(
        &VaultFile::standard(&path),
        me(),
        &account(),
        &keys,
        &TestUnsealer,
        &NoPerson,
        Composition {
            management: None,
            catalog: Rc::new(FactsLook::new(Facts::none())),
        },
    )
    .await;
    assert!(first.is_ok(), "{:?}", first.err());
    drop(first);
    assert!(path.exists());
    let again = open_connections(
        &VaultFile::chosen(&path),
        me(),
        &account(),
        &keys,
        &TestUnsealer,
        &NoPerson,
        Composition {
            management: None,
            catalog: Rc::new(FactsLook::new(Facts::none())),
        },
    )
    .await;
    assert!(again.is_ok(), "{:?}", again.err());
}
