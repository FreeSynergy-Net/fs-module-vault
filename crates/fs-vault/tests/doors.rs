//! Doors at the core: a door is given, consent is the person's own, and a not-yet shows nothing to the asker.
mod common;
use common::*;
use fs_vault::Verb;
use fs_vault::testing::spent;
use fs_vault::{Kind, Label, NewEntry, Purpose, Refusal, VaultError, consent_name, no_door};

fn refused<T: std::fmt::Debug>(r: Result<T, VaultError>) -> Refusal {
    match r {
        Err(VaultError::Refused(x)) => x,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn p() -> Purpose {
    Purpose::new("test.read").unwrap()
}

#[tokio::test]
async fn no_door_does_nothing_at_all() {
    let e = env().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    agree(&e.core, id).await;
    let n = no_door();
    assert_eq!(
        refused(e.core.lease(&n, id, p()).await),
        Refusal::NotAllowed
    );
    assert_eq!(refused(e.core.meta(&n, id).await), Refusal::NotAllowed);
    assert_eq!(refused(e.core.list(&n, &me()).await), Refusal::NotAllowed);
    assert_eq!(
        refused(e.core.generate(&n, new_entry()).await),
        Refusal::NotAllowed
    );
    assert_eq!(
        refused(
            e.core
                .disable(&n, id, spent(Verb::Disable, id, &n, None))
                .await
        ),
        Refusal::NotAllowed
    );
    let name = consent_name("runner:fs-module-broadcast").unwrap();
    assert_eq!(
        refused(
            e.core
                .allow(&n, id, &name, spent(Verb::Allow, id, &n, Some(&name)))
                .await
        ),
        Refusal::NotAllowed
    );
    // only the lock is open to everyone: it only closes
    e.core.lock(&n).await.unwrap();
}

#[tokio::test]
async fn the_first_lease_through_a_new_door_is_not_yet_then_the_person_agrees() {
    let e = env().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    assert_eq!(
        refused(e.core.lease(&runner(), id, p()).await),
        Refusal::NotYet
    );
    e.core
        .allow(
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
    assert!(e.core.lease(&runner(), id, p()).await.is_ok());
    let meta = e.core.meta(&door(), id).await.unwrap();
    let names: Vec<String> = meta.allowed.iter().map(ToString::to_string).collect();
    assert_eq!(
        names,
        vec!["runner:fs-module-broadcast"],
        "the entry holds a door name"
    );
    assert_eq!(
        refused(e.core.lease(&stranger(), id, p()).await),
        Refusal::NotYet,
        "the yes is for that one door"
    );
    // agreeing twice changes nothing
    e.core
        .allow(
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
    assert_eq!(e.core.meta(&door(), id).await.unwrap().allowed.len(), 1);
}

#[tokio::test]
async fn a_not_yet_shows_nothing_of_the_entry() {
    let e = env().await;
    let id = e
        .core
        .generate(
            &door(),
            NewEntry {
                kind: Kind::new("api-key").unwrap(),
                label: Label::new("LABEL-CANARY bank PIN").unwrap(),
            },
        )
        .await
        .unwrap();
    let err = e.core.lease(&runner(), id, p()).await.unwrap_err();
    let shown = format!("{err} {err:?}");
    assert!(
        !shown.contains("CANARY") && !shown.contains("bank"),
        "{shown}"
    );
    assert_eq!(
        shown.matches(&format!("{id:?}")).count(),
        0,
        "no entry id: {shown}"
    );
    let lines = e.audit.lines.borrow();
    let last = lines.last().unwrap();
    assert_eq!(last.outcome_hint, Some(Refusal::NotYet));
    assert!(!format!("{last:?}").contains("CANARY"), "{last:?}");
}

#[tokio::test]
async fn nobody_agrees_for_themselves() {
    let e = env().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    let own = runner().name().unwrap().clone();
    assert_eq!(
        refused(
            e.core
                .allow(
                    &runner(),
                    id,
                    &own,
                    spent(Verb::Allow, id, &runner(), Some(&own))
                )
                .await
        ),
        Refusal::NotAllowed
    );
    assert_eq!(
        refused(
            e.core
                .allow(
                    &plain_field(),
                    id,
                    &own,
                    spent(Verb::Allow, id, &plain_field(), Some(&own))
                )
                .await
        ),
        Refusal::NotAllowed
    );
    assert_eq!(
        refused(e.core.lease(&runner(), id, p()).await),
        Refusal::NotYet
    );
}

#[tokio::test]
async fn a_field_and_the_manager_never_lease_and_a_runner_never_reads_labels() {
    let e = env().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    let boss = door().name().unwrap().clone();
    e.core
        .allow(
            &door(),
            id,
            &boss,
            spent(Verb::Allow, id, &door(), Some(&boss)),
        )
        .await
        .unwrap();
    for d in [plain_field(), door()] {
        assert_eq!(
            refused(e.core.lease(&d, id, p()).await),
            Refusal::NotAllowed
        );
    }
    assert_eq!(
        refused(e.core.meta(&runner(), id).await),
        Refusal::NotAllowed
    );
    assert_eq!(
        refused(e.core.list(&runner(), &me()).await),
        Refusal::NotAllowed
    );
    assert_eq!(
        refused(e.core.meta(&plain_field(), id).await),
        Refusal::NotAllowed
    );
}

#[tokio::test]
async fn consent_for_a_kind_the_catalog_does_not_run_is_still_no() {
    let e = env().await;
    let id = e
        .core
        .generate(
            &door(),
            NewEntry {
                kind: Kind::new("password").unwrap(),
                label: Label::new("x").unwrap(),
            },
        )
        .await
        .unwrap();
    e.core
        .allow(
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
    assert_eq!(
        refused(e.core.lease(&runner(), id, p()).await),
        Refusal::NotAllowed,
        "the runner's catalog runs with api-key only: a name alone grants nothing"
    );
    let _ = e.core.meta(&door(), id).await.unwrap();
}

/// A door name is ASCII by the rules of its parts (`runner:` + provider name, `field:` + provider name + `/` + field name): a name that
/// only LOOKS like a real one (another script, full-width, invisible or format characters) is refused, so no consent can be stored for
/// a look-alike of a program the person knows.
#[test]
fn a_look_alike_door_name_is_refused() {
    let real = fs_vault::consent_name("runner:fs-module-broadcast");
    assert!(real.is_ok());
    for fake in [
        "runner:fs-module-br\u{43e}adcast",    // Cyrillic o in "broadcast"
        "runner:fs-module-bro\u{430}dcast",    // Cyrillic a
        "runner:fs-module-broadcast\u{200b}",  // zero width space
        "runner:fs-module-broad\u{ff43}ast",   // full-width c
        "runner:fs\u{2011}module-broadcast",   // non-breaking hyphen
        "runner:fs-module-broadcast\u{202e}",  // right-to-left override
        "field:fs-broadcast/stream-k\u{435}y", // Cyrillic e
        "runner:FS-MODULE-BROADCAST",          // upper case: a second door for the same program
    ] {
        assert!(
            fs_vault::consent_name(fake).is_err(),
            "look-alike accepted: {fake:?}"
        );
    }
}
