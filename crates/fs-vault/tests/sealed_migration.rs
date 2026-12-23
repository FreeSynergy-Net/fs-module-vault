//! V3 migration: a file of the first table shape (plain hex values) is refused before any step runs; an empty one is
//! migrated by step 2 and works.
mod common;
use common::*;
use fs_objects::v5::codec::text;
use fs_objects::v5::{Domain, Step, Store};
use fs_vault::tables::{ALLOWED_V1, AUDIT_V1, ENTRY, VALUE_V1};
use fs_vault::testing::MemoryKeySource;
use fs_vault::testing::TestUnsealer;
use fs_vault::{OpenError, Purpose, RootKeySource, VaultCore, VaultFileKey, open_or_init};
use fs_vault_envelope::NoPerson;

/// A file as the first table shape left it (step 1 only), encrypted, with a plain hex value when `plain` is true.
async fn old_file(plain: bool) -> (tempfile::TempDir, std::path::PathBuf, MemoryKeySource) {
    static T: [fs_objects::v5::Table; 4] = [ENTRY, ALLOWED_V1, VALUE_V1, AUDIT_V1];
    static S: [Step; 1] = [Step::Create(&T)];
    let old = Domain::new("vault", "old shape", &T, &S);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let key = keys.create(&account()).unwrap();
    std::fs::File::create(&path).unwrap();
    let store = Store::open_encrypted(path.to_str().unwrap(), 1, &VaultFileKey::new(key), "vault")
        .await
        .unwrap();
    store.register_domain(&old, 1).await.unwrap();
    if plain {
        let c = store.begin().await.unwrap();
        let id = "0190aaaa-0000-7000-8000-0000000000e1";
        let r = async {
            c.exec(
                "INSERT INTO vault_entry (id, kind, label, owner_id, owner_art, state, created, shown) \
                 VALUES (?, 'api-key', 'old', 'urn:uuid:0190aaaa-0000-7000-8000-000000000001', 'person', 'active', 1, 0)",
                vec![text(id)],
            )
            .await?;
            c.exec(
                "INSERT INTO vault_value (entry, value) VALUES (?, ?)",
                vec![text(id), text("6f6c64")],
            )
            .await
            .map(|_| ())
        }
        .await;
        c.finish(r).await.unwrap();
    }
    drop(store);
    (dir, path, keys)
}

#[tokio::test]
async fn a_file_with_plain_values_is_refused_and_left_untouched() {
    let (_dir, path, keys) = old_file(true).await;
    let before = std::fs::read(&path).unwrap();
    let r = open_or_init(&path, &account(), &keys, &TestUnsealer, &NoPerson, 2).await;
    assert!(matches!(r, Err(OpenError::PlainValues)), "{:?}", r.err());
    drop(r);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "refused before any step ran"
    );
}

#[tokio::test]
async fn an_old_file_without_values_is_migrated_and_works() {
    let (_dir, path, keys) = old_file(false).await;
    let opened = open_or_init(&path, &account(), &keys, &TestUnsealer, &NoPerson, 2)
        .await
        .unwrap();
    // An idle log is truncated at the open; a busy one would be a named state, never a refusal (K5 on R2).
    assert!(opened.log_truncated());
    let core = VaultCore::open(opened, me(), clock());
    let id = core
        .input(&door(), new_entry(), secret(b"after-migration"))
        .await
        .unwrap();
    agree(&core, id).await;
    let l = core
        .lease(&runner(), id, Purpose::new("test.read").unwrap())
        .await
        .unwrap();
    assert_eq!(
        core.material(&l).await.unwrap().expose_secret(),
        b"after-migration"
    );
}

/// A V3 file: the identity in the clear in `vault_identity` (column `secret`).
async fn v3_file() -> (tempfile::TempDir, std::path::PathBuf, MemoryKeySource) {
    use fs_vault::tables::{IDENTITY_V3, VALUE};
    static T: [fs_objects::v5::Table; 5] = [ENTRY, ALLOWED_V1, VALUE, AUDIT_V1, IDENTITY_V3];
    static S: [Step; 1] = [Step::Create(&T)];
    let old = Domain::new("vault", "v3 shape", &T, &S);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let key = keys.create(&account()).unwrap();
    std::fs::File::create(&path).unwrap();
    let store = Store::open_encrypted(path.to_str().unwrap(), 1, &VaultFileKey::new(key), "vault")
        .await
        .unwrap();
    store.register_domain(&old, 1).await.unwrap();
    let c = store.begin().await.unwrap();
    let r = c
        .exec(
            "INSERT INTO vault_identity (slot, secret) VALUES ('value-seal', 'AGE-SECRET-KEY-PLAIN')",
            Vec::new(),
        )
        .await
        .map(|_| ());
    c.finish(r).await.unwrap();
    drop(store);
    (dir, path, keys)
}

#[tokio::test]
async fn a_file_with_a_plain_identity_is_refused_and_left_untouched() {
    let (_dir, path, keys) = v3_file().await;
    let before = std::fs::read(&path).unwrap();
    let r = open_or_init(&path, &account(), &keys, &TestUnsealer, &NoPerson, 2).await;
    assert!(matches!(r, Err(OpenError::PlainIdentity)), "{:?}", r.err());
    drop(r);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "refused before step 3 ran"
    );
}

#[tokio::test]
async fn step_4_drops_program_consent_and_keeps_the_audit_lines_under_the_door_column() {
    let (_dir, path, keys) = old_file(false).await;
    {
        // reopen the old file as it was left, and put one consent of a program name and one audit line into it
        let k = keys.fetch(&account()).unwrap().unwrap();
        let store =
            Store::open_encrypted(path.to_str().unwrap(), 1, &VaultFileKey::new(k), "vault")
                .await
                .unwrap();
        let c = store.begin().await.unwrap();
        let id = "0190aaaa-0000-7000-8000-0000000000e1";
        let r = async {
            c.exec(
                "INSERT INTO vault_entry (id, kind, label, owner_id, owner_art, state, created, shown) \
                 VALUES (?, 'api-key', 'old', 'urn:uuid:0190aaaa-0000-7000-8000-000000000001', 'person', 'active', 1, 0)",
                vec![text(id)],
            )
            .await?;
            c.exec(
                "INSERT INTO vault_allowed (entry, program) VALUES (?, 'program:python3')",
                vec![text(id)],
            )
            .await?;
            c.exec(
                "INSERT INTO vault_audit (id, at, action, peer) VALUES ('0190aaaa-0000-7000-8000-0000000000f1', 1, 'lease', 'program:python3')",
                Vec::new(),
            )
            .await
            .map(|_| ())
        }
        .await;
        c.finish(r).await.unwrap();
    }
    let opened = open_or_init(&path, &account(), &keys, &TestUnsealer, &NoPerson, 2)
        .await
        .unwrap();
    let c = opened.store().read().await;
    let allowed = c
        .query("SELECT door FROM vault_allowed", Vec::new())
        .await
        .unwrap();
    assert!(
        allowed.is_empty(),
        "a program name is no door: consent is asked again"
    );
    let audit = c
        .query("SELECT door FROM vault_audit", Vec::new())
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "the audit line stays");
}
