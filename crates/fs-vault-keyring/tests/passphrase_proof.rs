//! P3c: the vault password as a proof of presence. The typed password must open the SEALED identity of the file; a wrong password, no
//! person and a way that proves nothing are no proof.
//!
//! Pattern: Integration test - the real `PassphraseUnsealer` (floor work factor), a real vault file, a scripted prompt.

use std::sync::Arc;

use fs_types::SecretId;
use fs_vault::testing::{MemoryKeySource, TestUnsealer};
use fs_vault::{
    At, Challenge, ChallengeId, ConnectionId, KeyAccount, NoPasswordProof, PassphraseProof,
    PresenceProof, ProofKind, Verb, ask, open_or_init,
};
use fs_vault_envelope::NoPerson;
use fs_vault_keyring::kit::ScriptedAsk;
use fs_vault_keyring::{PassphraseUnsealer, WorkFactor};

fn account() -> KeyAccount {
    KeyAccount::of("urn:uuid:0190aaaa-0000-7000-8000-000000000001")
}

fn challenge() -> Challenge {
    Challenge {
        id: ChallengeId::new(1),
        verb: Verb::Allow,
        entry: SecretId::new(fs_types::ObjectId([1; 16])),
        door: fs_vault::consent_name("runner:fs-module-broadcast").unwrap(),
        connection: ConnectionId::new(1),
        asked_at: At::from_millis(1_000),
    }
}

fn way() -> PassphraseUnsealer {
    PassphraseUnsealer::new(WorkFactor::floor())
}

/// A vault file sealed by the password "right-pass"; the store is kept alive with the directory.
async fn vault() -> (tempfile::TempDir, fs_vault::Opened) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let opened = open_or_init(
        &path,
        &account(),
        &MemoryKeySource::new(),
        &way(),
        &ScriptedAsk::new("right-pass"),
        1,
    )
    .await
    .unwrap();
    (dir, opened)
}

#[tokio::test]
async fn the_right_password_is_a_proof_and_a_wrong_one_is_not() {
    let (_dir, opened) = vault().await;
    let right = PassphraseProof::of_store(
        opened.store(),
        Arc::new(way()),
        Arc::new(ScriptedAsk::new("right-pass")),
    )
    .await
    .unwrap();
    assert_eq!(right.kind(), ProofKind::Passphrase);
    assert!(ask(&right, &challenge()).is_some(), "the right password");
    let wrong = PassphraseProof::of_store(
        opened.store(),
        Arc::new(way()),
        Arc::new(ScriptedAsk::new("wrong-pass")),
    )
    .await
    .unwrap();
    assert!(ask(&wrong, &challenge()).is_none(), "a wrong password");
}

#[tokio::test]
async fn nobody_at_the_prompt_is_no_proof() {
    let (_dir, opened) = vault().await;
    let nobody = PassphraseProof::of_store(opened.store(), Arc::new(way()), Arc::new(NoPerson))
        .await
        .unwrap();
    assert!(!nobody.prove(&challenge()));
}

#[tokio::test]
async fn a_way_that_proves_nothing_offers_no_password_proof() {
    let (_dir, opened) = vault().await;
    let got = PassphraseProof::of_store(
        opened.store(),
        Arc::new(TestUnsealer),
        Arc::new(ScriptedAsk::new("right-pass")),
    )
    .await;
    assert_eq!(got.err(), Some(NoPasswordProof::ProvesNothing));
}
