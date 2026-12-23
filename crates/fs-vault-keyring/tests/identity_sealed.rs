//! V4b for a record vault: the vault's own identity goes through the `Unsealer`, so it is never stored in the clear next to the ciphertext (not in
//! `vault.key`, not in `vault.db`). A control that can fail; open without the person is refused; a wrong passphrase is the one refusal.
//!
//! Pattern: Integration test over `open_record`, with a recording way to learn the identity text.

use std::sync::Mutex;
use std::time::Duration;

use fs_vault::open_record::open_record;
use fs_vault::testing::TestUnsealer;
use fs_vault::{Create, OpenError};
use fs_vault_envelope::{
    Ask, Keyed, NoPerson, Proof, SealedIdentity, UnsealRefusal, Unsealer, VaultIdentity,
};
use fs_vault_keyring::kit::ScriptedAsk;
use fs_vault_keyring::{PassphraseUnsealer, WorkFactor};

const WAIT: Duration = Duration::from_secs(10);

/// Passes everything to `inner` and remembers the identity text it was asked to seal.
struct Recording<U> {
    inner: U,
    seen: Mutex<Option<String>>,
}

impl<U: Keyed> Keyed for Recording<U> {
    fn key(&self) -> &str {
        self.inner.key()
    }
}

impl<U: Unsealer> Unsealer for Recording<U> {
    fn proves(&self) -> Proof {
        self.inner.proves()
    }
    fn seal(&self, i: &VaultIdentity, ask: &dyn Ask) -> Result<SealedIdentity, UnsealRefusal> {
        *self.seen.lock().unwrap() = Some(i.to_secret_text().expose_secret().clone());
        self.inner.seal(i, ask)
    }
    fn unseal(&self, s: &SealedIdentity, ask: &dyn Ask) -> Result<VaultIdentity, UnsealRefusal> {
        self.inner.unseal(s, ask)
    }
}

fn has(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// Make a vault with `way`; say whether the identity text is in any file of the folder, plain or as hex.
async fn found_in_files(way: &Recording<impl Unsealer>, ask: &dyn Ask) -> bool {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    drop(
        open_record(&path, way, ask, 1, Create::May, WAIT)
            .await
            .unwrap(),
    );
    let identity = way.seen.lock().unwrap().clone().unwrap();
    std::fs::read_dir(dir.path()).unwrap().any(|f| {
        let bytes = std::fs::read(f.unwrap().path()).unwrap();
        has(&bytes, identity.as_bytes()) || has(&bytes, hex(identity.as_bytes()).as_bytes())
    })
}

fn passphrase() -> Recording<PassphraseUnsealer> {
    Recording {
        inner: PassphraseUnsealer::new(WorkFactor::floor()),
        seen: Mutex::new(None),
    }
}

#[tokio::test]
async fn the_identity_is_in_no_file_under_the_passphrase_way() {
    assert!(!found_in_files(&passphrase(), &ScriptedAsk::new("a first password")).await);
}

#[tokio::test]
async fn the_scan_can_fail_a_way_that_stores_the_identity_plain_is_found() {
    let plain = Recording {
        inner: TestUnsealer,
        seen: Mutex::new(None),
    };
    assert!(
        found_in_files(&plain, &NoPerson).await,
        "control: the scan must see a plain identity"
    );
}

#[tokio::test]
async fn open_without_the_person_is_refused_new_file_and_existing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let way = passphrase();
    let r = open_record(&path, &way, &NoPerson, 1, Create::May, WAIT).await;
    assert!(matches!(r, Err(OpenError::Unseal(UnsealRefusal::NoPerson))));
    drop(
        open_record(
            &path,
            &way,
            &ScriptedAsk::new("pw-pw-pw-1"),
            1,
            Create::May,
            WAIT,
        )
        .await
        .unwrap(),
    );
    let r = open_record(&path, &way, &NoPerson, 2, Create::Never, WAIT).await;
    assert!(matches!(r, Err(OpenError::Unseal(UnsealRefusal::NoPerson))));
}

#[tokio::test]
async fn a_wrong_passphrase_is_the_one_refusal_and_the_right_one_opens() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let way = passphrase();
    drop(
        open_record(
            &path,
            &way,
            &ScriptedAsk::new("right-pass-1"),
            1,
            Create::May,
            WAIT,
        )
        .await
        .unwrap(),
    );
    let wrong = open_record(
        &path,
        &way,
        &ScriptedAsk::new("wrong-pass-1"),
        2,
        Create::Never,
        WAIT,
    )
    .await;
    assert_eq!(wrong.err(), Some(OpenError::Unseal(UnsealRefusal::Refused)));
    assert!(
        open_record(
            &path,
            &way,
            &ScriptedAsk::new("right-pass-1"),
            3,
            Create::Never,
            WAIT
        )
        .await
        .is_ok()
    );
}
