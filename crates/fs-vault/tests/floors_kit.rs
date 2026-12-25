//! The door floors of the vault as rows over the vault core (rows K-01, K-02, K-14, K-16 of `THREATS.md`).
//!
//! Known gap, no row on purpose: a runner door that was never agreed to hears `NotYet` for a real entry and `NotFound` for an
//! unknown id (the first lease asks the person), so the id of an existing entry is no secret from a runner (card in the CHECKLIST).
//!
//! Pattern: Conformance kit over the real core: what the native vault passes today is what a hosted shape must pass later.
//! Every row answers a question about WHAT A CALLER LEARNS, so a refusal is compared with the refusal for an entry that does not
//! exist (no oracle), never only with "an error".

mod common;

use common::*;
use fs_kernel_interfaces::vault::VaultAction;
use fs_kernel_types::{ObjectId, SecretId};
use fs_vault::testing::spent;
use fs_vault::{AccessKind, EntryState, Purpose, Refusal, VaultError, Verb};

/// Words that copy, publish or index a value: no vault action may carry one (K-02, K-14).
const COPYING_WORDS: [&str; 12] = [
    "clone", "merge", "link", "archive", "export", "share", "copy", "backup", "search", "index",
    "feed", "notify",
];

fn refusal<T: std::fmt::Debug>(r: Result<T, VaultError>) -> Refusal {
    match r {
        Err(VaultError::Refused(x)) => x,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn missing() -> SecretId {
    SecretId::new(ObjectId([0xEE; 16]))
}

#[test]
fn no_action_of_the_vault_is_a_word_that_copies_or_publishes() {
    for action in VaultAction::ALL {
        let word = action.word().to_string();
        for bad in COPYING_WORDS {
            assert!(
                !word.contains(bad),
                "the action `{word}` carries the copying word `{bad}`"
            );
        }
    }
}

/// Doors that are not the person's management field: a runner never agreed to, a runner that was, a field of another package.
fn outsiders() -> Vec<(&'static str, AccessKind)> {
    vec![
        ("stranger", stranger()),
        ("runner", runner()),
        ("plain field", plain_field()),
    ]
}

#[tokio::test]
async fn an_outsider_hears_the_same_for_a_real_entry_as_for_one_that_does_not_exist() {
    let e = env().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    for (who, d) in outsiders() {
        assert_eq!(
            refusal(e.core.meta(&d, id).await),
            refusal(e.core.meta(&d, missing()).await),
            "meta as {who}"
        );
        for verb in [Verb::Disable, Verb::Enable, Verb::Forget, Verb::Rotate] {
            let real = spent(verb, id, &d, None);
            let none = spent(verb, missing(), &d, None);
            let (a, b) = match verb {
                Verb::Disable => (
                    refusal(e.core.disable(&d, id, real).await),
                    refusal(e.core.disable(&d, missing(), none).await),
                ),
                Verb::Enable => (
                    refusal(e.core.enable(&d, id, real).await),
                    refusal(e.core.enable(&d, missing(), none).await),
                ),
                Verb::Forget => (
                    refusal(e.core.forget(&d, id, real).await),
                    refusal(e.core.forget(&d, missing(), none).await),
                ),
                _ => (
                    refusal(e.core.rotate(&d, id, real).await),
                    refusal(e.core.rotate(&d, missing(), none).await),
                ),
            };
            assert_eq!(a, b, "{verb:?} as {who}");
        }
    }
}

#[tokio::test]
async fn an_outsider_cannot_list_and_the_refusal_does_not_depend_on_what_is_stored() {
    let empty = env().await;
    let full = env().await;
    full.core.generate(&door(), new_entry()).await.unwrap();
    for (who, d) in outsiders() {
        assert_eq!(
            refusal(empty.core.list_mine(&d).await),
            refusal(full.core.list_mine(&d).await),
            "list as {who}: the answer must not tell an empty vault from a full one"
        );
    }
}

#[tokio::test]
async fn a_disabled_entry_hands_out_nothing_until_the_person_switches_it_on_again() {
    let e = env().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    agree(&e.core, id).await;
    let p = Purpose::new("kit.read").unwrap();
    assert!(e.core.lease(&runner(), id, p.clone()).await.is_ok());
    e.core
        .disable(&door(), id, spent(Verb::Disable, id, &door(), None))
        .await
        .unwrap();
    // The runner is told nothing about the state: the same refusal as for a door that was never agreed to.
    assert_eq!(
        refusal(e.core.lease(&runner(), id, p.clone()).await),
        Refusal::NotAllowed
    );
    // An outsider cannot switch it on, and a proof for another verb does not either.
    let by_runner = spent(Verb::Enable, id, &runner(), None);
    assert!(e.core.enable(&runner(), id, by_runner).await.is_err());
    let wrong = spent(Verb::Disable, id, &door(), None);
    assert_eq!(
        refusal(e.core.enable(&door(), id, wrong).await),
        Refusal::NotYet
    );
    assert_eq!(
        e.core.meta(&door(), id).await.unwrap().state,
        EntryState::Disabled
    );
    e.core
        .enable(&door(), id, spent(Verb::Enable, id, &door(), None))
        .await
        .unwrap();
    assert!(e.core.lease(&runner(), id, p).await.is_ok());
}

#[tokio::test]
async fn the_vault_folder_holds_only_the_vault_files_after_a_whole_life() {
    let e = env().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    agree(&e.core, id).await;
    let p = Purpose::new("kit.read").unwrap();
    let lease = e.core.lease(&runner(), id, p).await.unwrap();
    let _ = e.core.material(&lease).await.unwrap();
    e.core
        .forget(&door(), id, spent(Verb::Forget, id, &door(), None))
        .await
        .unwrap();
    for entry in std::fs::read_dir(e.dir.path()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            name.starts_with("vault."),
            "a file that is not the vault's own appeared: {name}"
        );
        for bad in COPYING_WORDS {
            assert!(!name.contains(bad), "{name} looks like a {bad}");
        }
    }
}
