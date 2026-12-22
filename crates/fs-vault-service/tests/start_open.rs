//! Starting the service: a vault file is made only at the default place; a chosen place that holds no file is refused, and nothing is
//! created there (a same-user program must not be able to move the vault and make the person type secrets into an empty one).
//!
//! Pattern: Mutation test - the rows run against `open_connections`, and the file system says whether anything was made.

use fs_kernel_types::{BasicValue, PersonArt, PersonRef, Reference};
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

/// K-c (advisor 2): a person who does not answer the unseal prompt (it timed out or was cancelled) leaves the vault exactly as it was:
/// the start is refused with a code word (no panic, no new vault, no new key), and the next start asks again and opens it.
#[tokio::test(flavor = "current_thread")]
async fn an_unanswered_unseal_prompt_leaves_the_vault_locked_and_the_next_start_asks_again() {
    use fs_vault_keyring::kit::ScriptedAsk;
    use fs_vault_keyring::{PassphraseUnsealer, WorkFactor};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let way = PassphraseUnsealer::new(WorkFactor::floor());
    let composed = || Composition {
        management: None,
        catalog: Rc::new(FactsLook::new(Facts::none())),
    };
    let made = open_connections(
        &VaultFile::standard(&path),
        me(),
        &account(),
        &keys,
        &way,
        &ScriptedAsk::new("right-password-1"),
        composed(),
    )
    .await;
    assert!(made.is_ok(), "{:?}", made.err());
    drop(made);
    let before = std::fs::read(&path).unwrap();

    // The prompt gets no answer (a timeout, a cancel): refused with a word, the file is untouched.
    let refused = open_connections(
        &VaultFile::chosen(&path),
        me(),
        &account(),
        &keys,
        &way,
        &NoPerson,
        composed(),
    )
    .await;
    let error = refused
        .err()
        .expect("an unanswered prompt does not open the vault");
    assert_ne!(
        error.kind(),
        std::io::ErrorKind::NotFound,
        "the vault is not missing, it is locked"
    );
    assert!(
        error
            .to_string()
            .chars()
            .all(|c| c.is_ascii_lowercase() || c == '-'),
        "a code word, never text: {error}"
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "the file is exactly as it was"
    );

    // A wrong answer is refused the same way; the right one then opens (the prompt is asked again, nothing was spent).
    let wrong = open_connections(
        &VaultFile::chosen(&path),
        me(),
        &account(),
        &keys,
        &way,
        &ScriptedAsk::new("wrong-password-1"),
        composed(),
    )
    .await;
    assert!(wrong.is_err());
    let again = open_connections(
        &VaultFile::chosen(&path),
        me(),
        &account(),
        &keys,
        &way,
        &ScriptedAsk::new("right-password-1"),
        composed(),
    )
    .await;
    assert!(again.is_ok(), "{:?}", again.err());
}
