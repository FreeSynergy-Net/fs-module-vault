//! The verb `change_way`: the door's power, a proof given for exactly this act, the audit line FIRST, one turn, and nothing runs when
//! any of these says no.
//!
//! Pattern: Command test over a core with a counting `WayChanger` (the real one is tested in fs-vault-keyring).

mod common;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use async_trait::async_trait;
use common::*;
use fs_vault::testing::spent;
use fs_vault::{Action, ChangeRefusal, Refusal, Spent, VaultError, Verb, WayChanger};

/// Counts how often the act ran and answers what it was told to.
struct Counting {
    ran: Arc<AtomicU32>,
    answer: Result<(), ChangeRefusal>,
}

#[async_trait(?Send)]
impl WayChanger for Counting {
    async fn change(&self, _open: &dyn Fn() -> bool) -> Result<(), ChangeRefusal> {
        self.ran.fetch_add(1, Ordering::SeqCst);
        self.answer
    }
}

fn proof() -> Spent {
    Spent::for_tests(Verb::ChangeWay, None, door().name().unwrap().clone())
}

async fn with_changer(answer: Result<(), ChangeRefusal>) -> (Env, Arc<AtomicU32>) {
    let mut e = env().await;
    let ran = Arc::new(AtomicU32::new(0));
    let plain = std::mem::replace(
        &mut e.core,
        env().await.core, // a throwaway to move out of; replaced below
    );
    e.core = plain.with_way_changer(Arc::new(Counting {
        ran: Arc::clone(&ran),
        answer,
    }));
    (e, ran)
}

fn refused(r: &Result<(), VaultError>) -> Option<Refusal> {
    match r {
        Err(VaultError::Refused(why)) => Some(*why),
        _ => None,
    }
}

#[tokio::test]
async fn the_management_door_with_a_fresh_proof_changes_the_way_and_the_line_comes_first() {
    let (e, ran) = with_changer(Ok(())).await;
    e.core.change_way(&door(), proof()).await.unwrap();
    assert_eq!(ran.load(Ordering::SeqCst), 1);
    let lines = e.audit.lines.borrow();
    let last = lines.last().expect("a line");
    assert_eq!(last.action, Action::ChangeWay);
    assert!(last.entry.is_none(), "an act on the vault, no entry");
    assert!(last.outcome_hint.is_none());
}

#[tokio::test]
async fn a_plain_field_and_a_runner_may_not() {
    let (e, ran) = with_changer(Ok(())).await;
    for other in [plain_field(), runner()] {
        let p = Spent::for_tests(Verb::ChangeWay, None, other.name().unwrap().clone());
        assert_eq!(
            refused(&e.core.change_way(&other, p).await),
            Some(Refusal::NotAllowed)
        );
    }
    assert_eq!(ran.load(Ordering::SeqCst), 0, "the act never ran");
}

#[tokio::test]
async fn a_proof_for_an_entry_verb_never_changes_the_way() {
    let (e, ran) = with_changer(Ok(())).await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(b"v"))
        .await
        .unwrap();
    let for_entry = spent(Verb::Forget, id, &door(), None);
    assert_eq!(
        refused(&e.core.change_way(&door(), for_entry).await),
        Some(Refusal::NotYet)
    );
    assert_eq!(ran.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn without_a_changer_the_verb_is_not_offered() {
    let e = env().await;
    assert_eq!(
        refused(&e.core.change_way(&door(), proof()).await),
        Some(Refusal::Unsupported)
    );
}

#[tokio::test]
async fn when_the_audit_is_down_the_act_does_not_run() {
    let (e, ran) = with_changer(Ok(())).await;
    *e.audit.fail.borrow_mut() = true;
    let r = e.core.change_way(&door(), proof()).await;
    assert!(matches!(r, Err(VaultError::Audit(_))));
    assert_eq!(ran.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_refused_new_password_is_bad_input_and_the_changer_said_why() {
    for why in [
        ChangeRefusal::TooShort,
        ChangeRefusal::SameAsOld,
        ChangeRefusal::NoNewPassword,
    ] {
        let (e, _) = with_changer(Err(why)).await;
        assert_eq!(
            refused(&e.core.change_way(&door(), proof()).await),
            Some(Refusal::BadInput),
            "{why:?}"
        );
    }
}

/// A changer whose prompt stays open until the test lets it go; then the second part locks the core out.
struct Waiting {
    open: Arc<tokio::sync::Notify>,
    second_ran: Arc<AtomicU32>,
}

struct Second(Arc<AtomicU32>);

#[async_trait(?Send)]
impl fs_vault::AskedWay for Second {
    async fn change_locking(
        self: Box<Self>,
        core: &dyn fs_vault::CoreSwitch,
    ) -> Result<(), ChangeRefusal> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let _locked = core.lock_out();
        Ok(())
    }
}

#[async_trait(?Send)]
impl WayChanger for Waiting {
    async fn change(&self, _: &dyn Fn() -> bool) -> Result<(), ChangeRefusal> {
        Err(ChangeRefusal::NotChangeable)
    }

    async fn ask_new(&self) -> Result<Option<Box<dyn fs_vault::AskedWay + '_>>, ChangeRefusal> {
        self.open.notified().await;
        Ok(Some(Box::new(Second(Arc::clone(&self.second_ran)))))
    }
}

#[tokio::test]
async fn a_prompt_that_is_open_holds_no_verb_of_the_core() {
    let e = env().await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(b"v"))
        .await
        .unwrap();
    let (open, second_ran) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(AtomicU32::new(0)),
    );
    let core = e.core.with_way_changer(Arc::new(Waiting {
        open: Arc::clone(&open),
        second_ran: Arc::clone(&second_ran),
    }));
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let at = door();
            let change = core.change_way(&at, proof());
            let others = async {
                // The prompt is open: every other verb still answers, and quickly.
                for _ in 0..3 {
                    let r = tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        core.meta(&door(), id),
                    )
                    .await;
                    assert!(
                        matches!(r, Ok(Ok(_))),
                        "a verb waited for the prompt: {r:?}"
                    );
                }
                assert_eq!(
                    second_ran.load(Ordering::SeqCst),
                    0,
                    "not before the answer"
                );
                open.notify_one();
            };
            let (changed, ()) = tokio::join!(change, others);
            changed.unwrap();
        })
        .await;
    assert_eq!(second_ran.load(Ordering::SeqCst), 1);
    assert!(core.is_locked_out());
}
