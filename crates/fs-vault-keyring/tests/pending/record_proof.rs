//! H3a package 1: the password proof of a vault opened by `open_record` reads the sealed identity from `vault.key` (the db has none): the right
//! password is a proof, a wrong one, no person and a way that proves nothing are not.
//!
//! Pattern: Integration test - the real `PassphraseUnsealer` (floor work factor), a real record vault, a scripted prompt.

use std::sync::Arc;
use std::time::Duration;

use fs_kernel_types::SecretId;
use fs_vault::open_record::open_record;
use fs_vault::testing::TestUnsealer;
use fs_vault::{
    At, Challenge, ChallengeId, ConnectionId, Create, NoPasswordProof, ProofKind, TemplateWords,
    Verb, ask,
};
use fs_vault_envelope::{Ask, NoPerson};
use fs_vault_keyring::kit::ScriptedAsk;
use fs_vault_keyring::{PassphraseUnsealer, WorkFactor};

fn challenge() -> Challenge {
    Challenge {
        id: ChallengeId::new(1),
        verb: Verb::Allow,
        entry: Some(SecretId::new(fs_kernel_types::ObjectId([1; 16]))),
        kind: None,
        label: fs_vault::Label::new("Mail login").unwrap(),
        door: fs_vault::consent_name("runner:fs-module-broadcast").unwrap(),
        asker: fs_vault::consent_name("runner:fs-module-broadcast").unwrap(),
        connection: ConnectionId::new(1),
        asked_at: At::from_millis(1_000),
        within: Duration::from_secs(60),
    }
}

fn words() -> Arc<TemplateWords> {
    Arc::new(
        TemplateWords::new(|verb| {
            Some(format!(
                "{}: {{entry}} for {{door}} (asked by {{asker}})",
                verb.word()
            ))
        })
        .unwrap(),
    )
}

fn way() -> PassphraseUnsealer {
    PassphraseUnsealer::new(WorkFactor::floor())
}

async fn vault() -> (tempfile::TempDir, fs_vault::Opened) {
    let dir = tempfile::tempdir().unwrap();
    let opened = open_record(
        &dir.path().join("vault.db"),
        &way(),
        &ScriptedAsk::new("right-pass"),
        1,
        Create::May,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    (dir, opened)
}

fn proof(opened: &fs_vault::Opened, typed: Arc<dyn Ask>) -> fs_vault::PassphraseProof {
    opened
        .password_proof(Arc::new(way()), typed, words())
        .unwrap()
}

#[tokio::test]
async fn the_right_password_is_a_proof_and_a_wrong_one_is_not_for_a_record_vault() {
    let (_dir, opened) = vault().await;
    let right = proof(&opened, Arc::new(ScriptedAsk::new("right-pass")));
    assert_eq!(fs_vault::PresenceProof::kind(&right), ProofKind::Passphrase);
    assert!(ask(&right, &challenge()).is_some(), "the right password");
    let wrong = proof(&opened, Arc::new(ScriptedAsk::new("wrong-pass")));
    assert!(ask(&wrong, &challenge()).is_none(), "a wrong password");
    let nobody = proof(&opened, Arc::new(NoPerson));
    assert!(ask(&nobody, &challenge()).is_none(), "nobody at the prompt");
}

#[tokio::test]
async fn a_way_that_proves_nothing_or_another_way_offers_no_password_proof() {
    let (_dir, opened) = vault().await;
    let nothing = opened.password_proof(Arc::new(TestUnsealer), Arc::new(NoPerson), words());
    assert!(matches!(
        nothing.err(),
        Some(NoPasswordProof::ProvesNothing)
    ));
}

#[test]
fn the_allow_sentence_shows_the_door_given_consent_and_the_door_that_asks() {
    use fs_vault::ChallengeWords;
    let words = TemplateWords::new(|verb| {
        Some(match verb {
            Verb::Allow => "Allow {door} to use {entry} (asked by {asker})".to_owned(),
            other => format!("{}: {{entry}} for {{door}}", other.word()),
        })
    })
    .expect("every verb has its words");
    let mut challenge = challenge();
    challenge.verb = Verb::Allow;
    challenge.asker = fs_vault::consent_name("runner:fs-module-mail").unwrap();
    let line = words.say(&challenge).expect("a sentence");
    let text = line.as_str();
    assert!(text.contains("runner:fs-module-broadcast"), "{text}");
    assert!(text.contains("asked by runner:fs-module-mail"), "{text}");
    // An allow template without the asking door makes no words at all.
    assert!(
        TemplateWords::new(|verb| Some(format!("{}: {{entry}} for {{door}}", verb.word())))
            .is_none()
    );
}
