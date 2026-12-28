//! Review M3.1: the FIRST vault password is held to the new-password rule; a short one makes no vault and no `vault.key`.
//!
//! Pattern: Integration test over `open_record` with the real passphrase way (floor work factor).

use std::time::Duration;

use fs_vault::open_record::open_record;
use fs_vault::{Create, NewPasswordRule, OpenError, RuledAsk};
use fs_vault_keyring::kit::ScriptedAsk;
use fs_vault_keyring::{PassphraseUnsealer, WorkFactor};

const WAIT: Duration = Duration::from_secs(10);

fn unsealer() -> PassphraseUnsealer {
    PassphraseUnsealer::new(WorkFactor::floor())
}

#[tokio::test]
async fn a_short_first_password_makes_no_vault() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let person = ScriptedAsk::new("x");
    let ruled = RuledAsk::new(&person, NewPasswordRule::at_least(12));
    let result = open_record(&path, &unsealer(), &ruled, 1, Create::May, WAIT).await;
    assert!(
        matches!(result, Err(OpenError::Unseal(_))),
        "a one-character first password is refused"
    );
    assert!(
        !path.exists() && !dir.path().join("vault.key").exists(),
        "no vault and no record were made"
    );
    // Nothing sealed: a second try with a long password makes the vault (so nothing was left behind).
    let good = ScriptedAsk::new("a long enough first password");
    let ruled = RuledAsk::new(&good, NewPasswordRule::at_least(12));
    assert!(
        open_record(&path, &unsealer(), &ruled, 2, Create::May, WAIT)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn the_existing_password_is_not_held_to_the_rule() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let good = ScriptedAsk::new("a long enough first password");
    let ruled = RuledAsk::new(&good, NewPasswordRule::at_least(12));
    drop(
        open_record(&path, &unsealer(), &ruled, 1, Create::May, WAIT)
            .await
            .unwrap(),
    );
    // The same password again at the next start (Unseal purpose) passes, whatever the rule says.
    let strict = RuledAsk::new(&good, NewPasswordRule::at_least(500));
    assert!(
        open_record(&path, &unsealer(), &strict, 2, Create::Never, WAIT)
            .await
            .is_ok()
    );
}
