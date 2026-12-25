//! The person's repair of a broken audit chain with the REAL passphrase way (floor work factor): it asks the password like the open does, a wrong
//! password changes nothing, the right one mends the chain and the vault opens again.
//!
//! Pattern: Integration test over `repair_audit` and `open_record`; the file is broken with a plain statement, as a writer of the file would.

use std::time::Duration;

use fs_vault::audit_repair::repair_audit;
use fs_vault::open_record::open_record;
use fs_vault::{Create, OpenError};
use fs_vault_keyring::kit::ScriptedAsk;
use fs_vault_keyring::{PassphraseUnsealer, WorkFactor};

const WAIT: Duration = Duration::from_secs(10);

fn way() -> PassphraseUnsealer {
    PassphraseUnsealer::new(WorkFactor::floor())
}

async fn broken_vault(dir: &std::path::Path) {
    let opened = open_record(
        &dir.join("vault.db"),
        &way(),
        &ScriptedAsk::new("right-password-1"),
        1,
        Create::May,
        WAIT,
    )
    .await
    .unwrap();
    let c = opened.store().begin().await.unwrap();
    let done = c
        .exec(
            "INSERT INTO vault_audit (id, at, action, seq, prev, mac) VALUES ('0190aaaa-0000-7000-8000-0000000000cc', 1, 'lease', 1, 'x', 'y')",
            Vec::new(),
        )
        .await
        .map(|_| ());
    c.finish(done).await.unwrap();
}

async fn open(
    dir: &std::path::Path,
    password: &'static str,
) -> Result<fs_vault::Opened, OpenError> {
    open_record(
        &dir.join("vault.db"),
        &way(),
        &ScriptedAsk::new(password),
        2,
        Create::Never,
        WAIT,
    )
    .await
}

#[tokio::test]
async fn a_wrong_password_repairs_nothing_and_the_right_one_mends_the_chain() {
    let dir = tempfile::tempdir().unwrap();
    broken_vault(dir.path()).await;
    // The broken vault is not opened, with the right password either.
    assert!(matches!(
        open(dir.path(), "right-password-1").await,
        Err(OpenError::Store(_))
    ));
    // A wrong password gets the one refusal of the way and changes nothing.
    let wrong = repair_audit(
        &dir.path().join("vault.db"),
        &way(),
        &ScriptedAsk::new("a-wrong-password"),
        3,
        WAIT,
    )
    .await;
    assert!(matches!(wrong, Err(OpenError::Unseal(_))), "{wrong:?}");
    assert!(open(dir.path(), "right-password-1").await.is_err());
    // The right one mends it: one bad line moved aside, the vault opens again.
    let done = repair_audit(
        &dir.path().join("vault.db"),
        &way(),
        &ScriptedAsk::new("right-password-1"),
        3,
        WAIT,
    )
    .await
    .unwrap();
    assert_eq!((done.kept, done.moved), (0, 1));
    assert!(open(dir.path(), "right-password-1").await.is_ok());
}
