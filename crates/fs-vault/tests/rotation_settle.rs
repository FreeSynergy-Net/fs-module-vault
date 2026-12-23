//! H3a package 2 of the vault wave (a)+(b): a REAL rotation (`rotation::prepare` + the three steps of `key_swap`) is cut after each step, and the
//! next open reads the stop (W6-M5): the right password finishes or cleans; the wrong-for-this-state password changes NOTHING and is told which one to use.
use std::path::Path;
use std::time::Duration;

use fs_vault::key_file::{KEY_FILE, KeyFolder, NEXT_FILE};
use fs_vault::key_swap::{finish, install_db, write_next};
use fs_vault::open_record::open_record;
use fs_vault::rotation::prepare_unchecked as prepare;
use fs_vault::{Create, OpenError, Opened, db_binding};
use fs_vault_envelope::{
    Ask, Keyed, NoPerson, Proof, SealedIdentity, UnsealRefusal, Unsealer, VaultIdentity,
};

const WAIT: Duration = Duration::from_secs(5);

/// A way whose "password" is a fixed word: the identity is sealed as `word + "\n" + text`, and only the same word opens it.
struct Pw(&'static str);

impl Keyed for Pw {
    fn key(&self) -> &'static str {
        "pw"
    }
}

impl Unsealer for Pw {
    fn proves(&self) -> Proof {
        Proof::Nothing
    }
    fn seal(&self, i: &VaultIdentity, _: &dyn Ask) -> Result<SealedIdentity, UnsealRefusal> {
        let text = i.to_secret_text();
        Ok(SealedIdentity::from_bytes(
            format!("{}\n{}", self.0, text.expose_secret()).into_bytes(),
        ))
    }
    fn unseal(&self, s: &SealedIdentity, _: &dyn Ask) -> Result<VaultIdentity, UnsealRefusal> {
        let all = String::from_utf8(s.as_bytes().to_vec()).map_err(|_| UnsealRefusal::Refused)?;
        let (word, text) = all.split_once('\n').ok_or(UnsealRefusal::Refused)?;
        if word != self.0 {
            return Err(UnsealRefusal::Refused);
        }
        VaultIdentity::parse(&fs_kernel_types::Secret::new(text.to_owned()))
            .ok_or(UnsealRefusal::Refused)
    }
}

/// A way that refuses to seal (nobody there): R4.
struct Nobody;
impl Keyed for Nobody {
    fn key(&self) -> &'static str {
        "pw"
    }
}
impl Unsealer for Nobody {
    fn proves(&self) -> Proof {
        Proof::Nothing
    }
    fn seal(&self, _: &VaultIdentity, _: &dyn Ask) -> Result<SealedIdentity, UnsealRefusal> {
        Err(UnsealRefusal::NoPerson)
    }
    fn unseal(&self, _: &SealedIdentity, _: &dyn Ask) -> Result<VaultIdentity, UnsealRefusal> {
        Err(UnsealRefusal::NoPerson)
    }
}

async fn open(dir: &Path, u: &dyn Unsealer) -> Result<Opened, OpenError> {
    open_record(&dir.join("vault.db"), u, &NoPerson, 1, Create::Never, WAIT).await
}

/// A vault made with "old-word", then rotated to "new-word" and cut after `steps` steps (0 = only the new db is prepared, 1 = + `vault.key.next`,
/// 2 = + the db renamed, 3 = + `vault.key` promoted).
async fn cut_after(steps: u8) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.db");
    let opened = open_record(&db, &Pw("old-word"), &NoPerson, 1, Create::May, WAIT)
        .await
        .unwrap();
    let prepared = prepare(&opened, &db, &Pw("new-word"), &NoPerson, 1)
        .await
        .unwrap();
    // R2: the old store is closed before the db is swapped.
    drop(opened);
    let folder = KeyFolder::new(dir.path());
    if steps >= 1 {
        write_next(&folder, prepared.next()).unwrap();
    }
    if steps >= 2 {
        install_db(dir.path(), prepared.new_db()).unwrap();
    }
    if steps >= 3 {
        finish(&folder).unwrap();
    }
    dir
}

fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut all: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap_or_default(),
            )
        })
        .filter(|(n, _)| {
            !std::path::Path::new(n)
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("lock"))
        })
        .collect();
    all.sort();
    all
}

#[tokio::test]
async fn a_prepared_copy_alone_is_cleaned_by_the_old_password() {
    let dir = cut_after(0).await;
    assert!(dir.path().join("vault.db.new").exists());
    let opened = open(dir.path(), &Pw("old-word")).await.unwrap();
    assert_eq!(
        db_binding::read(opened.store())
            .await
            .unwrap()
            .unwrap()
            .generation,
        0
    );
    assert!(!dir.path().join("vault.db.new").exists());
}

#[tokio::test]
async fn a_stop_after_step_one_the_old_password_removes_the_stale_next() {
    let dir = cut_after(1).await;
    assert!(dir.path().join(NEXT_FILE).exists());
    let opened = open(dir.path(), &Pw("old-word")).await.unwrap();
    assert_eq!(
        db_binding::read(opened.store())
            .await
            .unwrap()
            .unwrap()
            .generation,
        0
    );
    assert!(!dir.path().join(NEXT_FILE).exists());
    assert!(!dir.path().join("vault.db.new").exists());
}

#[tokio::test]
async fn a_stop_after_step_one_the_new_password_is_told_the_change_did_not_happen_and_nothing_changes()
 {
    let dir = cut_after(1).await;
    let before = files(dir.path());
    let r = open(dir.path(), &Pw("new-word")).await;
    assert!(matches!(r, Err(OpenError::ChangeNotDone)));
    assert_eq!(files(dir.path()), before);
}

#[tokio::test]
async fn a_stop_after_step_two_the_new_password_finishes_the_swap() {
    let dir = cut_after(2).await;
    let next = KeyFolder::new(dir.path()).read(NEXT_FILE).unwrap().unwrap();
    let opened = open(dir.path(), &Pw("new-word")).await.unwrap();
    assert_eq!(
        db_binding::read(opened.store())
            .await
            .unwrap()
            .unwrap()
            .generation,
        1
    );
    drop(opened);
    assert!(!dir.path().join(NEXT_FILE).exists());
    assert_eq!(
        KeyFolder::new(dir.path()).read(KEY_FILE).unwrap(),
        Some(next)
    );
}

#[tokio::test]
async fn a_stop_after_step_two_the_old_password_is_told_to_use_the_new_one_and_nothing_changes() {
    let dir = cut_after(2).await;
    let before = files(dir.path());
    let r = open(dir.path(), &Pw("old-word")).await;
    assert!(matches!(r, Err(OpenError::PasswordChanged)));
    assert_eq!(files(dir.path()), before);
}

#[tokio::test]
async fn after_the_last_step_only_the_new_password_opens_and_the_old_one_opens_nothing() {
    let dir = cut_after(3).await;
    assert!(matches!(
        open(dir.path(), &Pw("old-word")).await,
        Err(OpenError::Unseal(_))
    ));
    drop(open(dir.path(), &Pw("new-word")).await.unwrap());
}

#[tokio::test]
async fn a_third_password_in_any_stop_changes_nothing() {
    for steps in 0..=3 {
        let dir = cut_after(steps).await;
        let before = files(dir.path());
        let r = open(dir.path(), &Pw("third-word")).await;
        assert!(matches!(r, Err(OpenError::Unseal(_))), "stop {steps}");
        assert_eq!(files(dir.path()), before, "stop {steps}");
    }
}

#[tokio::test]
async fn no_new_password_means_no_file_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.db");
    let opened = open_record(&db, &Pw("old-word"), &NoPerson, 1, Create::May, WAIT)
        .await
        .unwrap();
    let before = files(dir.path());
    assert!(prepare(&opened, &db, &Nobody, &NoPerson, 1).await.is_err());
    assert_eq!(files(dir.path()), before);
}

#[tokio::test]
async fn a_record_vault_refuses_the_db_way_change_and_the_password_change_object() {
    // W7: the identity lives in `vault.key`; both old doors would leave the old password opening and proving.
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.db");
    let opened = open_record(&db, &Pw("old-word"), &NoPerson, 1, Create::May, WAIT)
        .await
        .unwrap();
    let before = files(dir.path());
    let r = opened.change_way(&Pw("new-word"), &NoPerson).await;
    assert!(matches!(r, Err(OpenError::RotateInstead)));
    let r = opened.password_change(
        std::sync::Arc::new(Pw("old-word")),
        std::sync::Arc::new(NoPerson),
        fs_vault::NewPasswordRule::at_least(8),
        WAIT,
    );
    assert!(matches!(r, Err(fs_vault::ChangeRefusal::NotChangeable)));
    // The old password still opens the old pair and the db did not change.
    assert_eq!(files(dir.path()), before);
    drop(opened);
    drop(open(dir.path(), &Pw("old-word")).await.unwrap());
}

#[tokio::test]
async fn the_whole_rotation_locks_the_old_pair_out_and_the_new_password_opens() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.db");
    let opened = open_record(&db, &Pw("old-word"), &NoPerson, 1, Create::May, WAIT)
        .await
        .unwrap();
    let prepared = prepare(&opened, &db, &Pw("new-word"), &NoPerson, 1)
        .await
        .unwrap();
    fs_vault::rotation::commit(opened, &db, prepared)
        .await
        .unwrap();
    // R3: the start lock is free again, so these opens can run at once; R2: no sidecar is left.
    assert!(matches!(
        open(dir.path(), &Pw("old-word")).await,
        Err(OpenError::Unseal(_))
    ));
    let again = open(dir.path(), &Pw("new-word")).await.unwrap();
    assert_eq!(
        db_binding::read(again.store())
            .await
            .unwrap()
            .unwrap()
            .generation,
        1
    );
    assert!(!dir.path().join(NEXT_FILE).exists());
    assert!(!dir.path().join("vault.db.new").exists());
}

#[tokio::test]
async fn a_live_clone_of_the_store_stops_the_swap_and_leaves_the_old_pair() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.db");
    let opened = open_record(&db, &Pw("old-word"), &NoPerson, 1, Create::May, WAIT)
        .await
        .unwrap();
    let prepared = prepare(&opened, &db, &Pw("new-word"), &NoPerson, 1)
        .await
        .unwrap();
    let before = files(dir.path());
    let held = opened.store().clone();
    let r = fs_vault::rotation::commit(opened, &db, prepared).await;
    assert!(matches!(r, Err(OpenError::Store(_))));
    drop(held);
    let after = files(dir.path());
    assert!(!dir.path().join("vault.db.new").exists());
    assert_eq!(after.len() + 1, before.len(), "only the new db went");
    drop(open(dir.path(), &Pw("old-word")).await.unwrap());
}
