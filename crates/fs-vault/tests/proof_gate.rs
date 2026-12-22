//! B1 in the core: the verbs that need a fresh proof take the `Spent` of exactly this action; a proof for another verb, entry or door
//! is no proof, and `preview` asks the door's rules without writing a line or changing anything.
//!
//! Pattern: Integration test over the real core with the recording audit.

mod common;

use common::*;
use fs_kernel_types::{ObjectId, SecretId};
use fs_vault::testing::spent;
use fs_vault::{Action, EntryState, Refusal, VaultError, Verb};

fn refused<T: std::fmt::Debug>(r: Result<T, VaultError>) -> Refusal {
    match r {
        Err(VaultError::Refused(x)) => x,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn a_proof_for_another_verb_is_no_proof() {
    let e = env().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    let wrong = spent(Verb::Disable, id, &door(), None);
    assert_eq!(
        refused(e.core.forget(&door(), id, wrong).await),
        Refusal::NotYet
    );
    assert_eq!(
        e.core.meta(&door(), id).await.unwrap().state,
        EntryState::Active
    );
}

#[tokio::test]
async fn a_proof_for_another_entry_is_no_proof() {
    let e = env().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    let other_entry = SecretId::new(ObjectId([9; 16]));
    let wrong = spent(Verb::Disable, other_entry, &door(), None);
    assert_eq!(
        refused(e.core.disable(&door(), id, wrong).await),
        Refusal::NotYet
    );
}

#[tokio::test]
async fn a_proof_for_another_door_is_no_proof_and_allow_names_the_door_that_is_given_consent() {
    let e = env().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    let given = runner().name().unwrap().clone();
    // A proof for the asking door is no proof for the door that is given consent.
    let wrong = spent(Verb::Allow, id, &door(), None);
    assert_eq!(
        refused(e.core.allow(&door(), id, &given, wrong).await),
        Refusal::NotYet
    );
    let right = spent(Verb::Allow, id, &door(), Some(&given));
    e.core.allow(&door(), id, &given, right).await.unwrap();
}

#[tokio::test]
async fn preview_writes_no_line_and_changes_nothing() {
    let e = env().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    let before = e.audit.lines.borrow().len();
    let meta = e.core.preview(Verb::Forget, &door(), id).await.unwrap();
    assert_eq!(meta.id, id);
    assert_eq!(
        e.audit.lines.borrow().len(),
        before,
        "a dry run writes nothing"
    );
    assert_eq!(
        e.core.meta(&door(), id).await.unwrap().state,
        EntryState::Active
    );
}

#[tokio::test]
async fn a_door_that_may_not_do_the_verb_is_refused_before_any_prompt() {
    let e = env().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    // A runner has no power to forget; a plain field neither. The refusal is the same one the verb itself gives.
    assert_eq!(
        refused(e.core.preview(Verb::Forget, &runner(), id).await),
        Refusal::NotAllowed
    );
    assert_eq!(
        refused(e.core.preview(Verb::Allow, &plain_field(), id).await),
        Refusal::NotAllowed
    );
    // A forgotten entry cannot be given consent.
    e.core
        .forget(&door(), id, spent(Verb::Forget, id, &door(), None))
        .await
        .unwrap();
    assert_eq!(
        refused(e.core.preview(Verb::Allow, &door(), id).await),
        Refusal::Forgotten
    );
    assert!(
        !e.audit
            .lines
            .borrow()
            .iter()
            .any(|l| l.action == Action::ProofPassphrase)
    );
}
