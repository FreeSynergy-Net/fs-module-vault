//! Review M3.1: the FIRST vault password is held to the new-password rule; a short one makes no vault and writes no identity.

use fs_vault::testing::MemoryKeySource;
use fs_vault::{KeyAccount, NewPasswordRule, OpenError, RuledAsk, open_or_init};
use fs_vault_keyring::kit::ScriptedAsk;
use fs_vault_keyring::{PassphraseUnsealer, WorkFactor};

fn account() -> KeyAccount {
    KeyAccount::of("urn:uuid:0190aaaa-0000-7000-8000-000000000001")
}

fn unsealer() -> PassphraseUnsealer {
    PassphraseUnsealer::new(WorkFactor::floor())
}

#[tokio::test]
async fn a_short_first_password_makes_no_vault() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let person = ScriptedAsk::new("x");
    let ruled = RuledAsk::new(&person, NewPasswordRule::at_least(12));
    let source = MemoryKeySource::new();
    let result = open_or_init(&path, &account(), &source, &unsealer(), &ruled, 1).await;
    assert!(
        matches!(result, Err(OpenError::Unseal(_))),
        "a one-character first password is refused"
    );
    // Nothing sealed: a second try with a long password makes the vault (so no identity was left behind).
    let good = ScriptedAsk::new("a long enough first password");
    let ruled = RuledAsk::new(&good, NewPasswordRule::at_least(12));
    assert!(
        open_or_init(&path, &account(), &source, &unsealer(), &ruled, 2)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn the_existing_password_is_not_held_to_the_rule() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let source = MemoryKeySource::new();
    let good = ScriptedAsk::new("a long enough first password");
    let ruled = RuledAsk::new(&good, NewPasswordRule::at_least(12));
    drop(
        open_or_init(&path, &account(), &source, &unsealer(), &ruled, 1)
            .await
            .unwrap(),
    );
    // The same password again at the next start (Unseal purpose) passes, whatever the rule says.
    let strict = RuledAsk::new(&good, NewPasswordRule::at_least(500));
    assert!(
        open_or_init(&path, &account(), &source, &unsealer(), &strict, 2)
            .await
            .is_ok()
    );
}
