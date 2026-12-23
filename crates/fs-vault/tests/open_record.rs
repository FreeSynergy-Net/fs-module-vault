//! H1 of the vault wave (a)+(b): the open of a vault whose file key and identity live in `vault.key` (create, reopen, the orphan and missing-key
//! rules O1/O2, one unseal, the binding judged before any row).
mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use fs_vault::key_file::{KEY_FILE, KeyFileError, NEW_FILE};
use fs_vault::open_record::open_record;
use fs_vault::testing::TestUnsealer;
use fs_vault::{Create, OpenError, VaultCore};
use fs_vault_envelope::{
    Ask, Keyed, NoPerson, Proof, SealedIdentity, UnsealRefusal, Unsealer, VaultIdentity,
};

const WAIT: Duration = Duration::from_secs(5);

/// `TestUnsealer` that counts how often the identity is opened.
#[derive(Default)]
struct Counting(AtomicUsize);

impl Keyed for Counting {
    fn key(&self) -> &'static str {
        "test"
    }
}

impl Unsealer for Counting {
    fn proves(&self) -> Proof {
        TestUnsealer.proves()
    }
    fn seal(&self, i: &VaultIdentity, a: &dyn Ask) -> Result<SealedIdentity, UnsealRefusal> {
        TestUnsealer.seal(i, a)
    }
    fn unseal(&self, s: &SealedIdentity, a: &dyn Ask) -> Result<VaultIdentity, UnsealRefusal> {
        self.0.fetch_add(1, Ordering::SeqCst);
        TestUnsealer.unseal(s, a)
    }
}

/// Another way word (the same bytes), to meet a record of a different way.
struct Other;

impl Keyed for Other {
    fn key(&self) -> &'static str {
        "other"
    }
}

impl Unsealer for Other {
    fn proves(&self) -> Proof {
        TestUnsealer.proves()
    }
    fn seal(&self, i: &VaultIdentity, a: &dyn Ask) -> Result<SealedIdentity, UnsealRefusal> {
        TestUnsealer.seal(i, a)
    }
    fn unseal(&self, s: &SealedIdentity, a: &dyn Ask) -> Result<VaultIdentity, UnsealRefusal> {
        TestUnsealer.unseal(s, a)
    }
}

async fn open(
    dir: &std::path::Path,
    u: &dyn Unsealer,
    create: Create,
) -> Result<fs_vault::Opened, OpenError> {
    open_record(&dir.join("vault.db"), u, &NoPerson, 1, create, WAIT).await
}

#[tokio::test]
async fn a_new_vault_is_made_with_its_record_and_opens_again_with_one_unseal() {
    let dir = tempfile::tempdir().unwrap();
    let opened = open(dir.path(), &TestUnsealer, Create::May).await.unwrap();
    assert!(opened.log_truncated());
    let core = VaultCore::open(opened, me(), clock());
    let id = core
        .input(&door(), new_entry(), secret(b"kept"))
        .await
        .unwrap();
    drop(core);
    assert!(dir.path().join(KEY_FILE).exists());
    assert!(
        !dir.path().join(NEW_FILE).exists(),
        "the new record was renamed"
    );
    let counting = Counting::default();
    let again = open(dir.path(), &counting, Create::Never).await.unwrap();
    assert_eq!(
        counting.0.load(Ordering::SeqCst),
        1,
        "ONE prompt, ONE unseal"
    );
    let core = VaultCore::open(again, me(), clock());
    assert!(core.meta(&door(), id).await.is_ok());
}

#[cfg(unix)]
#[tokio::test]
async fn the_record_file_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    drop(open(dir.path(), &TestUnsealer, Create::May).await.unwrap());
    let mode = std::fs::metadata(dir.path().join(KEY_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[tokio::test]
async fn a_db_without_its_record_is_refused_and_never_given_a_new_key() {
    let dir = tempfile::tempdir().unwrap();
    drop(open(dir.path(), &TestUnsealer, Create::May).await.unwrap());
    std::fs::remove_file(dir.path().join(KEY_FILE)).unwrap();
    let before = std::fs::read(dir.path().join("vault.db")).unwrap();
    let r = open(dir.path(), &TestUnsealer, Create::May).await;
    assert!(matches!(r, Err(OpenError::KeyFileMissing)));
    assert!(
        !dir.path().join(KEY_FILE).exists(),
        "no record was made over an existing db"
    );
    assert_eq!(std::fs::read(dir.path().join("vault.db")).unwrap(), before);
}

#[tokio::test]
async fn a_record_without_its_db_is_refused_and_never_deleted() {
    let dir = tempfile::tempdir().unwrap();
    drop(open(dir.path(), &TestUnsealer, Create::May).await.unwrap());
    let kept = std::fs::read(dir.path().join(KEY_FILE)).unwrap();
    std::fs::remove_file(dir.path().join("vault.db")).unwrap();
    for create in [Create::May, Create::Never] {
        let r = open(dir.path(), &TestUnsealer, create).await;
        assert!(matches!(r, Err(OpenError::KeyFileOrphan)), "{create:?}");
        assert_eq!(std::fs::read(dir.path().join(KEY_FILE)).unwrap(), kept);
    }
}

#[tokio::test]
async fn only_a_leftover_new_record_without_a_db_is_cleaned() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(NEW_FILE), "leftover").unwrap();
    let r = open(dir.path(), &TestUnsealer, Create::Never).await;
    assert!(matches!(r, Err(OpenError::Missing)));
    assert!(!dir.path().join(NEW_FILE).exists());
    assert!(!dir.path().join("vault.db").exists(), "nothing was made");
}

#[tokio::test]
async fn a_record_of_another_way_or_another_vault_opens_nothing() {
    let dir = tempfile::tempdir().unwrap();
    drop(open(dir.path(), &TestUnsealer, Create::May).await.unwrap());
    let r = open(dir.path(), &Other, Create::Never).await;
    assert!(matches!(r, Err(OpenError::WayDiffers)));
    // The record of ANOTHER vault in its place: its key does not open this db.
    let other_dir = tempfile::tempdir().unwrap();
    drop(
        open(other_dir.path(), &TestUnsealer, Create::May)
            .await
            .unwrap(),
    );
    std::fs::copy(other_dir.path().join(KEY_FILE), dir.path().join(KEY_FILE)).unwrap();
    let r = open(dir.path(), &TestUnsealer, Create::Never).await;
    assert!(r.is_err(), "a foreign record must not open the db");
}

#[tokio::test]
async fn a_changed_byte_in_the_record_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    drop(open(dir.path(), &TestUnsealer, Create::May).await.unwrap());
    let path = dir.path().join(KEY_FILE);
    let mut text = std::fs::read_to_string(&path).unwrap();
    let at = text.rfind('a').or_else(|| text.rfind('1')).unwrap();
    text.replace_range(at..=at, if &text[at..=at] == "a" { "b" } else { "2" });
    std::fs::write(&path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let r = open(dir.path(), &TestUnsealer, Create::Never).await;
    assert!(r.is_err());
    let _ = KeyFileError::Binding;
}

#[tokio::test]
async fn a_pending_next_record_refuses_the_open_and_a_half_made_new_db_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    drop(open(dir.path(), &TestUnsealer, Create::May).await.unwrap());
    std::fs::write(dir.path().join("vault.db.new"), "half").unwrap();
    std::fs::write(dir.path().join("vault.db.new-wal"), "half").unwrap();
    drop(
        open(dir.path(), &TestUnsealer, Create::Never)
            .await
            .unwrap(),
    );
    assert!(!dir.path().join("vault.db.new").exists());
    assert!(!dir.path().join("vault.db.new-wal").exists());
    // A pending next record: refused until the rotation head repairs it, nothing is changed.
    std::fs::copy(dir.path().join(KEY_FILE), dir.path().join("vault.key.next")).unwrap();
    let r = open(dir.path(), &TestUnsealer, Create::Never).await;
    assert!(matches!(r, Err(OpenError::KeyFile(KeyFileError::Binding))));
    assert!(dir.path().join("vault.key.next").exists());
}

#[tokio::test]
async fn a_create_cut_before_the_db_rename_is_cleaned_and_made_again() {
    let dir = tempfile::tempdir().unwrap();
    // The state after step 1 and 2 of `make`: the new record and a half-made temp db, no `vault.db`, no `vault.key`.
    std::fs::write(dir.path().join(NEW_FILE), "leftover").unwrap();
    std::fs::write(dir.path().join("vault.db.new"), "half").unwrap();
    std::fs::write(dir.path().join("vault.db.new-wal"), "half").unwrap();
    let opened = open(dir.path(), &TestUnsealer, Create::May).await.unwrap();
    drop(opened);
    assert!(dir.path().join(KEY_FILE).exists());
    assert!(!dir.path().join(NEW_FILE).exists());
    assert!(!dir.path().join("vault.db.new").exists());
    open(dir.path(), &TestUnsealer, Create::Never)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_create_cut_after_the_db_rename_is_finished_by_the_next_open() {
    let dir = tempfile::tempdir().unwrap();
    drop(open(dir.path(), &TestUnsealer, Create::May).await.unwrap());
    // The state after step 3 of `make`: the db is in place, the record still has its new name.
    std::fs::rename(dir.path().join(KEY_FILE), dir.path().join(NEW_FILE)).unwrap();
    let counting = Counting::default();
    let opened = open(dir.path(), &counting, Create::Never).await.unwrap();
    drop(opened);
    assert!(dir.path().join(KEY_FILE).exists());
    assert!(!dir.path().join(NEW_FILE).exists());
    assert_eq!(counting.0.load(Ordering::SeqCst), 1);
}
