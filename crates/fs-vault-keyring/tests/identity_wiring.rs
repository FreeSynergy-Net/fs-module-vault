//! V4b: the vault's own identity goes through the `Unsealer`, so it is never stored in the clear next to the
//! ciphertext. Red first: the identity text is not findable in the file (outer encryption OFF; a control that can
//! fail); open without the person is refused under the passphrase way; a wrong passphrase is the one refusal;
//! switching the way keeps the entries readable, and only through the proper unseal.
//!
//! Pattern: Integration test – `open_or_init` with the real `PassphraseUnsealer` (floor work factor) and a recording way.

use std::path::Path;
use std::sync::Mutex;

use fs_kernel_types::{BasicValue, PersonArt, PersonRef, Reference, Secret};
use fs_objects::v5::{Clock, Store};
use fs_vault::Verb;
use fs_vault::rules_kit::{manager, runner};
use fs_vault::testing::spent;
use fs_vault::testing::{MemoryKeySource, TestUnsealer};
use fs_vault::{
    KeyAccount, Kind, Label, NewEntry, OpenError, Purpose, ValueSeal, VaultCore, open_or_init,
};
use fs_vault_envelope::{
    Ask, Keyed, NoPerson, Proof, SealedIdentity, UnsealRefusal, Unsealer, VaultIdentity,
};
use fs_vault_keyring::PassphraseUnsealer;
use fs_vault_keyring::WorkFactor;
use fs_vault_keyring::kit::ScriptedAsk;

fn account() -> KeyAccount {
    KeyAccount::of("urn:uuid:0190aaaa-0000-7000-8000-000000000001")
}

fn me() -> PersonRef {
    PersonRef {
        id: Reference::parse("urn:uuid:0190aaaa-0000-7000-8000-000000000001").unwrap(),
        art: PersonArt::Person,
        abzug: None,
    }
}

fn passphrase_way() -> PassphraseUnsealer {
    PassphraseUnsealer::new(WorkFactor::floor())
}

fn entry() -> NewEntry {
    NewEntry {
        kind: Kind::new("api-key").unwrap(),
        label: Label::new("test key").unwrap(),
    }
}

/// Put a value in, open the file again with `unsealer`/`ask` and read it back (`None` = the open was refused).
async fn read_back(
    path: &Path,
    keys: &MemoryKeySource,
    unsealer: &dyn Unsealer,
    ask: &dyn Ask,
    id: fs_kernel_types::SecretId,
) -> Result<Vec<u8>, OpenError> {
    let opened = open_or_init(path, &account(), keys, unsealer, ask, 9).await?;
    let core = VaultCore::open(opened, me(), Clock::system());
    let l = core
        .lease(
            &runner("fs-module-broadcast"),
            id,
            Purpose::new("test.read").unwrap(),
        )
        .await
        .unwrap();
    let v = core.material(&l).await.unwrap().expose_secret().clone();
    Ok(v)
}

async fn put(
    path: &Path,
    keys: &MemoryKeySource,
    unsealer: &dyn Unsealer,
    ask: &dyn Ask,
) -> fs_kernel_types::SecretId {
    let opened = open_or_init(path, &account(), keys, unsealer, ask, 1)
        .await
        .unwrap();
    let core = VaultCore::open(opened, me(), Clock::system());
    let id = core
        .input(&manager(), entry(), Secret::new(b"kept-value".to_vec()))
        .await
        .unwrap();
    let name = runner("fs-module-broadcast").name().unwrap().clone();
    core.allow(
        &manager(),
        id,
        &name,
        spent(Verb::Allow, id, &manager(), Some(&name)),
    )
    .await
    .unwrap();
    id
}

/// Delegates to `inner` and remembers the identity text it was asked to seal: the thing that must not be in the file.
struct Recording<U: Unsealer> {
    inner: U,
    seen: Mutex<Option<String>>,
}

impl<U: Unsealer> Keyed for Recording<U> {
    fn key(&self) -> &str {
        self.inner.key()
    }
}

impl<U: Unsealer> Unsealer for Recording<U> {
    fn proves(&self) -> Proof {
        self.inner.proves()
    }
    fn seal(&self, id: &VaultIdentity, ask: &dyn Ask) -> Result<SealedIdentity, UnsealRefusal> {
        *self.seen.lock().unwrap() = Some(id.to_secret_text().expose_secret().clone());
        self.inner.seal(id, ask)
    }
    fn unseal(&self, s: &SealedIdentity, ask: &dyn Ask) -> Result<VaultIdentity, UnsealRefusal> {
        self.inner.unseal(s, ask)
    }
}

fn has(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        use std::fmt::Write as _;
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// A file with the outer encryption OFF, a value in it, and the identity text the way saw.
async fn scan_file(unsealer: &Recording<impl Unsealer>, ask: &dyn Ask) -> (bool, bool) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("plain.db");
    let store = Store::open(path.to_str().unwrap(), 1).await.unwrap();
    store
        .register_domain(&fs_vault::tables::DOMAIN, 1)
        .await
        .unwrap();
    let _seal = ValueSeal::of_store(&store, unsealer, ask).await.unwrap();
    drop(store);
    let identity = unsealer.seen.lock().unwrap().clone().unwrap();
    let mut plain = false;
    let mut as_hex = false;
    for f in std::fs::read_dir(dir.path()).unwrap() {
        let bytes = std::fs::read(f.unwrap().path()).unwrap();
        plain |= has(&bytes, identity.as_bytes());
        as_hex |= has(&bytes, hex(identity.as_bytes()).as_bytes());
    }
    (plain, as_hex)
}

#[tokio::test]
async fn the_identity_is_not_in_the_file_under_the_passphrase_way() {
    let way = Recording {
        inner: passphrase_way(),
        seen: Mutex::new(None),
    };
    let (plain, as_hex) = scan_file(&way, &ScriptedAsk::new("pw")).await;
    assert!(!plain && !as_hex, "the identity text is in the file");
}

#[tokio::test]
async fn the_scan_can_fail_a_way_that_stores_the_identity_plain_is_found() {
    let way = Recording {
        inner: TestUnsealer,
        seen: Mutex::new(None),
    };
    let (plain, as_hex) = scan_file(&way, &NoPerson).await;
    assert!(
        plain || as_hex,
        "control: the scan must see a plain identity"
    );
}

#[tokio::test]
async fn open_without_the_person_is_refused_new_file_and_existing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let way = passphrase_way();
    let r = open_or_init(&path, &account(), &keys, &way, &NoPerson, 1).await;
    assert!(
        matches!(r, Err(OpenError::Unseal(UnsealRefusal::NoPerson))),
        "{:?}",
        r.err()
    );
    drop(r);
    let id = put(&path, &keys, &way, &ScriptedAsk::new("pw")).await;
    let r = read_back(&path, &keys, &way, &NoPerson, id).await;
    assert_eq!(r.err(), Some(OpenError::Unseal(UnsealRefusal::NoPerson)));
}

#[tokio::test]
async fn a_wrong_passphrase_is_the_one_refusal_and_the_right_one_opens() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let way = passphrase_way();
    let id = put(&path, &keys, &way, &ScriptedAsk::new("right")).await;
    let r = read_back(&path, &keys, &way, &ScriptedAsk::new("wrong"), id).await;
    assert_eq!(r.err(), Some(OpenError::Unseal(UnsealRefusal::Refused)));
    let v = read_back(&path, &keys, &way, &ScriptedAsk::new("right"), id)
        .await
        .unwrap();
    assert_eq!(v, b"kept-value");
}

#[tokio::test]
async fn switching_the_way_keeps_the_entries_readable_only_through_the_proper_unseal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let way = passphrase_way();
    let id = put(&path, &keys, &way, &ScriptedAsk::new("old")).await;

    // same way, new passphrase
    let opened = open_or_init(&path, &account(), &keys, &way, &ScriptedAsk::new("old"), 2)
        .await
        .unwrap();
    opened
        .change_way(&way, &ScriptedAsk::new("new"))
        .await
        .unwrap();
    drop(opened);
    let r = read_back(&path, &keys, &way, &ScriptedAsk::new("old"), id).await;
    assert_eq!(r.err(), Some(OpenError::Unseal(UnsealRefusal::Refused)));
    assert_eq!(
        read_back(&path, &keys, &way, &ScriptedAsk::new("new"), id)
            .await
            .unwrap(),
        b"kept-value"
    );

    // another way: the old way no longer opens it (named refusal), the new one does
    let opened = open_or_init(&path, &account(), &keys, &way, &ScriptedAsk::new("new"), 3)
        .await
        .unwrap();
    opened.change_way(&TestUnsealer, &NoPerson).await.unwrap();
    drop(opened);
    let r = read_back(&path, &keys, &way, &ScriptedAsk::new("new"), id).await;
    assert_eq!(r.err(), Some(OpenError::WayDiffers));
    assert_eq!(
        read_back(&path, &keys, &TestUnsealer, &NoPerson, id)
            .await
            .unwrap(),
        b"kept-value"
    );
}
