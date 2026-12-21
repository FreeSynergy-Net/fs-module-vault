//! Changing the password: the new one is asked at the service's prompt, held to the rule, never the old one, and the old seal stays
//! until the new one is stored (atomic).
//!
//! Pattern: Integration test - the real `PassphraseUnsealer` (floor work factor), a real vault file, a scripted prompt.

use std::sync::Arc;

use fs_vault::testing::{MemoryKeySource, TestUnsealer};
use fs_vault::{
    ChangeRefusal, KeyAccount, NewPasswordRule, OpenError, Opened, WayChanger, open_or_init,
};
use fs_vault_envelope::NoPerson;
use fs_vault_keyring::kit::ScriptedAsk;
use fs_vault_keyring::{PassphraseUnsealer, WorkFactor};

fn account() -> KeyAccount {
    KeyAccount::of("urn:uuid:0190aaaa-0000-7000-8000-000000000001")
}

fn way() -> PassphraseUnsealer {
    PassphraseUnsealer::new(WorkFactor::floor())
}

async fn open(
    path: &std::path::Path,
    keys: &MemoryKeySource,
    password: &str,
) -> Result<Opened, OpenError> {
    open_or_init(
        path,
        &account(),
        keys,
        &way(),
        &ScriptedAsk::new(password),
        1,
    )
    .await
}

/// A file sealed by "old-password-1"; `change` asked with `typed` as the new one.
async fn changed(
    typed: &str,
    min: usize,
) -> (
    tempfile::TempDir,
    MemoryKeySource,
    Result<(), ChangeRefusal>,
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let opened = open(&path, &keys, "old-password-1").await.unwrap();
    let change = opened
        .password_change(
            Arc::new(way()),
            Arc::new(ScriptedAsk::new(typed)),
            NewPasswordRule::at_least(min),
            std::time::Duration::from_secs(30),
        )
        .unwrap();
    let done = change.change(&|| true).await;
    drop((change, opened));
    (dir, keys, done)
}

#[tokio::test]
async fn a_good_new_password_replaces_the_old_one() {
    let (dir, keys, done) = changed("a-brand-new-password", 12).await;
    assert_eq!(done, Ok(()));
    let path = dir.path().join("vault.db");
    assert!(
        open(&path, &keys, "old-password-1").await.is_err(),
        "the old one no longer opens"
    );
    assert!(open(&path, &keys, "a-brand-new-password").await.is_ok());
}

#[tokio::test]
async fn a_refused_new_password_leaves_the_old_seal_in_place() {
    for (typed, why) in [
        ("short", ChangeRefusal::TooShort),
        ("old-password-1", ChangeRefusal::SameAsOld),
    ] {
        let (dir, keys, done) = changed(typed, 12).await;
        assert_eq!(done, Err(why), "{typed}");
        let path = dir.path().join("vault.db");
        assert!(
            open(&path, &keys, "old-password-1").await.is_ok(),
            "{typed}: the old one still opens"
        );
    }
}

#[tokio::test]
async fn nobody_at_the_prompt_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let opened = open(&path, &keys, "old-password-1").await.unwrap();
    let change = opened
        .password_change(
            Arc::new(way()),
            Arc::new(NoPerson),
            NewPasswordRule::at_least(12),
            std::time::Duration::from_secs(30),
        )
        .unwrap();
    assert_eq!(
        change.change(&|| true).await,
        Err(ChangeRefusal::NoNewPassword)
    );
    drop((change, opened));
    assert!(open(&path, &keys, "old-password-1").await.is_ok());
}

#[test]
fn the_floor_holds_whatever_the_data_says() {
    assert_eq!(
        NewPasswordRule::at_least(1).min(),
        fs_vault::MIN_CHARS_FLOOR
    );
    assert_eq!(NewPasswordRule::at_least(20).min(), 20);
}

#[tokio::test]
async fn a_way_that_proves_nothing_has_no_password_to_change() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let opened = open_or_init(
        &path,
        &account(),
        &MemoryKeySource::new(),
        &TestUnsealer,
        &NoPerson,
        1,
    )
    .await
    .unwrap();
    let got = opened.password_change(
        Arc::new(TestUnsealer),
        Arc::new(ScriptedAsk::new("a-brand-new-password")),
        NewPasswordRule::at_least(12),
        std::time::Duration::from_secs(30),
    );
    assert_eq!(got.err(), Some(ChangeRefusal::NotChangeable));
}

/// A new-password prompt that stays open until the test lets it go.
struct WaitingAsk(std::sync::Mutex<std::sync::mpsc::Receiver<()>>);

impl fs_vault_envelope::Ask for WaitingAsk {
    fn passphrase(&self, _: fs_vault_envelope::Purpose) -> Option<fs_vault_envelope::Passphrase> {
        let _ = self.0.lock().expect("a lock").recv();
        fs_vault_envelope::Passphrase::new("a-brand-new-password".to_owned())
    }
}

/// M2: while the person types the new password the runtime keeps serving: the future is pending (no thread blocked), and it finishes
/// after the prompt answers.
#[tokio::test]
async fn the_prompt_does_not_block_the_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let opened = open(&path, &keys, "old-password-1").await.unwrap();
    let (release, wait) = std::sync::mpsc::channel();
    let change = opened
        .password_change(
            Arc::new(way()),
            Arc::new(WaitingAsk(std::sync::Mutex::new(wait))),
            NewPasswordRule::at_least(12),
            std::time::Duration::from_secs(30),
        )
        .unwrap();
    let pending = change.change(&|| true);
    tokio::pin!(pending);
    // A blocked runtime thread would hang right here, in the first poll.
    let first = tokio::time::timeout(std::time::Duration::from_millis(300), &mut pending).await;
    assert!(
        first.is_err(),
        "the change ended before the prompt answered"
    );
    release.send(()).unwrap();
    assert_eq!(pending.await, Ok(()));
}

/// A lock while the person types the new password stops the change: the answer is `Locked` and the old password still opens the vault.
#[tokio::test]
async fn a_lock_during_the_prompt_stops_the_change() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let opened = open(&path, &keys, "old-password-1").await.unwrap();
    let change = opened
        .password_change(
            Arc::new(way()),
            Arc::new(ScriptedAsk::new("a-brand-new-password")),
            NewPasswordRule::at_least(12),
            std::time::Duration::from_secs(30),
        )
        .unwrap();
    let locked = std::cell::Cell::new(false);
    // The lock arrives after the prompt started: the check runs once the person has answered.
    locked.set(true);
    assert_eq!(
        change.change(&|| !locked.get()).await,
        Err(ChangeRefusal::Locked)
    );
    drop((change, opened));
    assert!(open(&path, &keys, "old-password-1").await.is_ok());
}

/// A prompt that never answers (a pinentry that ignores its own timeout) ends at the deadline: the change is refused, nothing replaced.
#[tokio::test]
async fn a_prompt_that_never_answers_ends_at_the_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let opened = open(&path, &keys, "old-password-1").await.unwrap();
    let (_hold, wait) = std::sync::mpsc::channel::<()>();
    let change = opened
        .password_change(
            Arc::new(way()),
            Arc::new(WaitingAsk(std::sync::Mutex::new(wait))),
            NewPasswordRule::at_least(12),
            std::time::Duration::from_millis(300),
        )
        .unwrap();
    let started = std::time::Instant::now();
    assert_eq!(change.change(&|| true).await, Err(ChangeRefusal::TimedOut));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    drop((change, opened));
    assert!(open(&path, &keys, "old-password-1").await.is_ok());
}

/// The password way, except that sealing is refused as `Unavailable` at once (a way that cannot be reached).
struct Unreachable(PassphraseUnsealer);

impl fs_vault_envelope::Keyed for Unreachable {
    fn key(&self) -> &'static str {
        fs_vault_keyring::PASSPHRASE_KEY
    }
}

impl fs_vault_envelope::Unsealer for Unreachable {
    fn proves(&self) -> fs_vault_envelope::Proof {
        self.0.proves()
    }

    fn seal(
        &self,
        _: &fs_vault_envelope::VaultIdentity,
        _: &dyn fs_vault_envelope::Ask,
    ) -> Result<fs_vault_envelope::SealedIdentity, fs_vault_envelope::UnsealRefusal> {
        Err(fs_vault_envelope::UnsealRefusal::Unavailable)
    }

    fn unseal(
        &self,
        sealed: &fs_vault_envelope::SealedIdentity,
        ask: &dyn fs_vault_envelope::Ask,
    ) -> Result<fs_vault_envelope::VaultIdentity, fs_vault_envelope::UnsealRefusal> {
        self.0.unseal(sealed, ask)
    }
}

/// A way that refuses `Unavailable` at once says `way-unreachable`, never `prompt-timed-out` (only the deadline says that).
#[tokio::test]
async fn an_unreachable_way_is_not_a_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let opened = open(&path, &keys, "old-password-1").await.unwrap();
    let change = opened
        .password_change(
            Arc::new(Unreachable(way())),
            Arc::new(ScriptedAsk::new("a-brand-new-password")),
            NewPasswordRule::at_least(12),
            std::time::Duration::from_secs(30),
        )
        .unwrap();
    assert_eq!(
        change.change(&|| true).await,
        Err(ChangeRefusal::Unreachable)
    );
    drop((change, opened));
    assert!(open(&path, &keys, "old-password-1").await.is_ok());
}
