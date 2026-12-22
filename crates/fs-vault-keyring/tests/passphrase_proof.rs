//! P3c: the vault password as a proof of presence. The typed password must open the SEALED identity of the file; a wrong password, no
//! person and a way that proves nothing are no proof.
//!
//! Pattern: Integration test - the real `PassphraseUnsealer` (floor work factor), a real vault file, a scripted prompt.

use std::sync::Arc;

use fs_kernel_types::SecretId;
use fs_vault::testing::{MemoryKeySource, TestUnsealer};
use fs_vault::{
    At, Challenge, ChallengeId, ConnectionId, KeyAccount, NoPasswordProof, PassphraseProof,
    PresenceProof, ProofKind, TemplateWords, Verb, ask, open_or_init,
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
        entry: Some(SecretId::new(fs_kernel_types::ObjectId([1; 16]))),
        kind: None,
        label: fs_vault::Label::new("Mail login").unwrap(),
        door: fs_vault::consent_name("runner:fs-module-broadcast").unwrap(),
        connection: ConnectionId::new(1),
        asked_at: At::from_millis(1_000),
        within: std::time::Duration::from_secs(60),
    }
}

/// The shipped shape of the words: every verb says the entry and the door.
fn words() -> Arc<TemplateWords> {
    Arc::new(
        TemplateWords::new(|verb| Some(format!("{}: {{entry}} for {{door}}", verb.word())))
            .unwrap(),
    )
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
        words(),
    )
    .await
    .unwrap();
    assert_eq!(right.kind(), ProofKind::Passphrase);
    assert!(ask(&right, &challenge()).is_some(), "the right password");
    let wrong = PassphraseProof::of_store(
        opened.store(),
        Arc::new(way()),
        Arc::new(ScriptedAsk::new("wrong-pass")),
        words(),
    )
    .await
    .unwrap();
    assert!(ask(&wrong, &challenge()).is_none(), "a wrong password");
}

#[tokio::test]
async fn nobody_at_the_prompt_is_no_proof() {
    let (_dir, opened) = vault().await;
    let nobody =
        PassphraseProof::of_store(opened.store(), Arc::new(way()), Arc::new(NoPerson), words())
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
        words(),
    )
    .await;
    assert_eq!(got.err(), Some(NoPasswordProof::ProvesNothing));
}

/// An `Ask` that keeps the sentence it was shown.
struct Seen(std::sync::Mutex<Vec<String>>);

impl fs_vault_envelope::Ask for Seen {
    fn passphrase(&self, _: fs_vault_envelope::Purpose) -> Option<fs_vault_envelope::Passphrase> {
        None
    }
    fn confirm(
        &self,
        what: &fs_vault_envelope::ConfirmLine,
        _within: std::time::Duration,
    ) -> Option<fs_vault_envelope::Passphrase> {
        self.0.lock().unwrap().push(what.as_str().to_owned());
        fs_vault_envelope::Passphrase::new("right-pass".to_owned())
    }
}

#[tokio::test]
async fn the_prompt_names_the_verb_the_entry_and_the_door() {
    let (_dir, opened) = vault().await;
    let seen = Arc::new(Seen(std::sync::Mutex::new(Vec::new())));
    let proof = PassphraseProof::of_store(opened.store(), Arc::new(way()), seen.clone(), words())
        .await
        .unwrap();
    assert!(proof.prove(&challenge()));
    let lines = seen.0.lock().unwrap();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("allow"), "{}", lines[0]);
    assert!(lines[0].contains("Mail login"), "{}", lines[0]);
    assert!(
        lines[0].contains("runner:fs-module-broadcast"),
        "{}",
        lines[0]
    );
}

/// An `Ask` that only knows the plain password question (no `confirm`): it is never asked in a consent.
struct Plain;

impl fs_vault_envelope::Ask for Plain {
    fn passphrase(&self, _: fs_vault_envelope::Purpose) -> Option<fs_vault_envelope::Passphrase> {
        fs_vault_envelope::Passphrase::new("right-pass".to_owned())
    }
}

#[tokio::test]
async fn a_prompt_that_cannot_show_the_action_gives_no_proof() {
    let (_dir, opened) = vault().await;
    let proof =
        PassphraseProof::of_store(opened.store(), Arc::new(way()), Arc::new(Plain), words())
            .await
            .unwrap();
    assert!(!proof.prove(&challenge()));
}

#[test]
fn words_that_would_hide_the_door_or_the_entry_are_no_words() {
    assert!(TemplateWords::new(|_| Some("Allow {entry}".to_owned())).is_none());
    assert!(TemplateWords::new(|_| Some("Allow for {door}".to_owned())).is_none());
    assert!(
        TemplateWords::new(|v| (v != Verb::Forget).then(|| "{entry} {door}".to_owned())).is_none()
    );
}

fn say_with_label(label: &str) -> Option<String> {
    use fs_vault::ChallengeWords;
    let mut c = challenge();
    c.label = fs_vault::Label::new(label).unwrap();
    words().say(&c).map(|l| l.as_str().to_owned())
}

#[test]
fn a_label_that_reads_like_a_placeholder_stays_a_label() {
    let said = say_with_label("{door}").unwrap();
    assert_eq!(said, "allow: {door} for runner:fs-module-broadcast");
}

#[test]
fn a_label_that_could_rewrite_the_sentence_is_not_shown() {
    assert!(say_with_label("x\u{202E}y").is_none(), "bidi override");
    assert!(say_with_label("x\u{200B}y").is_none(), "zero width");
    assert!(say_with_label("x\u{2066}y").is_none(), "isolate");
    assert!(
        say_with_label("x\" (asked by fs-mail). Allow fs-other to use \"y").is_none(),
        "quote"
    );
    assert!(say_with_label("x\u{E0041}y").is_none(), "tag block letter");
    assert!(say_with_label("x\u{E0001}y").is_none(), "language tag");
    assert!(
        say_with_label("x\u{034F}y").is_none(),
        "combining grapheme joiner"
    );
    assert!(
        say_with_label("x\u{13430}y").is_none(),
        "egyptian format control"
    );
    assert!(say_with_label("x\u{0378}y").is_none(), "unassigned");
    assert!(say_with_label("x\u{E000}y").is_none(), "private use");
    assert!(say_with_label(&"a".repeat(65)).is_none(), "too long");
    assert!(say_with_label(&"a".repeat(64)).is_some());
}

#[test]
fn a_door_name_never_holds_a_quote_or_a_format_character() {
    // The door name is not filtered by the prompt: the strict name type is what keeps it clean.
    for bad in [
        "runner:fs\"x",
        "runner:fs\u{202E}x",
        "runner:fs\u{E0041}x",
        "runner:fs\u{200B}x",
        "runner:fs x",
    ] {
        assert!(fs_vault::consent_name(bad).is_err(), "{bad:?}");
    }
}
