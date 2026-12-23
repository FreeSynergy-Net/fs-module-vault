//! The composed management kit: the shared prompt place (M1).
//!
//! Pattern: Integration test over `ManagementKit::prepare`.

use std::sync::Mutex;
use std::sync::mpsc::{Receiver, channel};

use fs_vault::open_record::open_record;
use fs_vault::rotation_way::LockOutProof;
use fs_vault::{CoreSwitch, Create};
use fs_vault_envelope::{Passphrase, Purpose};
use fs_vault_keyring::kit::ScriptedAsk;
use fs_vault_keyring::{PassphraseUnsealer, WorkFactor};

use super::*;

/// The core as the way changer sees it, always open.
struct Open;

impl CoreSwitch for Open {
    fn is_open(&self) -> bool {
        true
    }

    fn lock_out(&self) -> LockOutProof {
        LockOutProof::for_tests()
    }
}

/// A new-password prompt that stays open until the test lets it go.
struct Waiting(Mutex<Receiver<()>>);

impl Ask for Waiting {
    fn passphrase(&self, _: Purpose) -> Option<Passphrase> {
        let _ = self.0.lock().expect("lock").recv();
        Passphrase::new("a-brand-new-password".to_owned())
    }
}

/// Through the composed `Prepared`: the gate is free for the new-password prompt, a consent prompt cannot open while it is open,
/// and the gate is free again afterwards (the proof half is covered by the consent tests over the same gate).
#[tokio::test]
async fn the_new_password_prompt_and_a_consent_prompt_never_stand_open_together() {
    let dir = tempfile::tempdir().unwrap();
    let unsealer = || Arc::new(PassphraseUnsealer::new(WorkFactor::floor()));
    let opened = open_record(
        &dir.path().join("vault.db"),
        &*unsealer(),
        &ScriptedAsk::new("old-password-1"),
        1,
        Create::May,
        std::time::Duration::from_secs(10),
    )
    .await
    .unwrap();
    let (release, wait) = channel();
    let kit = ManagementKit {
        unsealer: unsealer(),
        ask: Arc::new(Waiting(Mutex::new(wait))),
        words: Arc::new(crate::prompt_texts::parse_words(crate::prompt_texts::SHIPPED).unwrap()),
        limits: ConsentLimits::standard(),
    };
    let prepared = kit
        .prepare(&opened, &dir.path().join("vault.db"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let gate = Arc::clone(&prepared.gate);
    let way = Arc::clone(&prepared.way);
    let change = way.change_locking(&Open);
    tokio::pin!(change);
    // The new-password prompt is open (the first poll started it on its own thread): a consent prompt cannot take the place.
    let first = tokio::time::timeout(std::time::Duration::from_millis(300), &mut change).await;
    assert!(
        first.is_err(),
        "the change ended before the prompt answered"
    );
    assert!(
        !gate.take(5),
        "a consent prompt opened during the new-password prompt"
    );
    release.send(()).unwrap();
    assert_eq!(change.await, Ok(()));
    // Afterwards the place is free again.
    assert!(gate.take(5));
    gate.release(5);
}
