//! The password change of a record vault with the REAL passphrase way (floor work factor): the new password is held to the rule and to "not the old one",
//! the swap works, only the new password opens afterwards. (The swap and the recovery rows with fake ways are in fs-vault.)
//!
//! Pattern: Integration test over `rotation::prepare_change` + `commit`.

use std::sync::Arc;
use std::time::Duration;

use fs_vault::open_record::open_record;
use fs_vault::rotation::{commit, prepare_change};
use fs_vault::{ChangeRefusal, Create, NewPasswordRule, OpenError, Opened, Spent, Verb};
use fs_vault_envelope::{Ask, Passphrase, Purpose, Unsealer};
use fs_vault_keyring::kit::ScriptedAsk;
use fs_vault_keyring::{PassphraseUnsealer, WorkFactor};

const WAIT: Duration = Duration::from_secs(10);

fn way() -> Arc<dyn Unsealer> {
    Arc::new(PassphraseUnsealer::new(WorkFactor::floor()))
}

/// The person types `new` for the new password (Seal) and `old` for the old one (Unseal).
struct Phased(&'static str, &'static str);

impl Ask for Phased {
    fn passphrase(&self, purpose: Purpose) -> Option<Passphrase> {
        Passphrase::new(
            (if purpose == Purpose::Seal {
                self.1
            } else {
                self.0
            })
            .to_owned(),
        )
    }
}

fn door() -> fs_vault::AccessName {
    fs_vault::consent_name("runner:rows").unwrap()
}

async fn vault(dir: &std::path::Path) -> Opened {
    open_record(
        &dir.join("vault.db"),
        &*way(),
        &ScriptedAsk::new("old-password-1"),
        1,
        Create::May,
        WAIT,
    )
    .await
    .unwrap()
}

async fn change(
    opened: &Opened,
    dir: &std::path::Path,
    new: &'static str,
) -> Result<fs_vault::rotation::Prepared, ChangeRefusal> {
    prepare_change(
        opened,
        &dir.join("vault.db"),
        Spent::for_tests(Verb::ChangeWay, None, door()),
        &door(),
        (way(), way()),
        Arc::new(Phased("old-password-1", new)),
        NewPasswordRule::at_least(12),
        Duration::from_secs(30),
        1,
    )
    .await
}

#[tokio::test]
async fn a_too_short_new_password_and_the_old_one_are_refused_and_nothing_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let opened = vault(dir.path()).await;
    let before = std::fs::read_dir(dir.path()).unwrap().count();
    let short = change(&opened, dir.path(), "short").await;
    assert_eq!(short.err(), Some(ChangeRefusal::TooShort));
    let same = change(&opened, dir.path(), "old-password-1").await;
    assert_eq!(same.err(), Some(ChangeRefusal::SameAsOld));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), before);
}

#[tokio::test]
async fn the_change_swaps_the_pair_and_only_the_new_password_opens() {
    let dir = tempfile::tempdir().unwrap();
    let opened = vault(dir.path()).await;
    let made = change(&opened, dir.path(), "a brand new password")
        .await
        .unwrap();
    commit(opened, &dir.path().join("vault.db"), made)
        .await
        .unwrap();
    let path = dir.path().join("vault.db");
    let old = open_record(
        &path,
        &*way(),
        &ScriptedAsk::new("old-password-1"),
        2,
        Create::Never,
        WAIT,
    )
    .await;
    assert!(matches!(old, Err(OpenError::Unseal(_))));
    let new = open_record(
        &path,
        &*way(),
        &ScriptedAsk::new("a brand new password"),
        3,
        Create::Never,
        WAIT,
    )
    .await;
    assert!(new.is_ok());
}

/// K-25: a `vault.key` from BEFORE the change put back beside the db AFTER it opens nothing (the generation and the binding differ; the old counter line
/// does not verify for the new db), and the new pair keeps the count: it never starts again.
#[tokio::test]
async fn a_record_from_before_the_change_with_the_db_after_it_is_refused_and_the_count_goes_on() {
    let dir = tempfile::tempdir().unwrap();
    let opened = vault(dir.path()).await;
    let path = dir.path().join("vault.db");
    let old_record = std::fs::read(dir.path().join("vault.key")).unwrap();
    let made = change(&opened, dir.path(), "a brand new password")
        .await
        .unwrap();
    commit(opened, &path, made).await.unwrap();
    let after = std::fs::read_to_string(dir.path().join("vault.key")).unwrap();
    let count = fs_vault_envelope::KeyFileText::parse(&after)
        .unwrap()
        .counter
        .value_unchecked();
    assert!(count >= 1, "the rotation itself is a counted write");
    // The old record, the old password.
    std::fs::write(dir.path().join("vault.key"), old_record).unwrap();
    let back = open_record(
        &path,
        &*way(),
        &ScriptedAsk::new("old-password-1"),
        2,
        Create::Never,
        WAIT,
    )
    .await;
    assert!(back.is_err(), "the old record opened the new db");
}
