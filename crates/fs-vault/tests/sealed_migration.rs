//! V3 migration: a file of the first table shape (plain hex values) is refused before any step runs; an empty one is
//! migrated by step 2 and works.
mod common;
use common::*;
use fs_objects::v5::codec::text;
use fs_objects::v5::{Domain, Step, Store};
use fs_vault::tables::{ALLOWED, AUDIT, ENTRY, VALUE_V1};
use fs_vault::testing::MemoryKeySource;
use fs_vault::{OpenError, Purpose, RootKeySource, VaultCore, VaultFileKey, open_or_init};

/// A file as the first table shape left it (step 1 only), encrypted, with a plain hex value when `plain` is true.
async fn old_file(plain: bool) -> (tempfile::TempDir, std::path::PathBuf, MemoryKeySource) {
    static T: [fs_objects::v5::Table; 4] = [ENTRY, ALLOWED, VALUE_V1, AUDIT];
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
    let r = open_or_init(&path, &account(), &keys, 2).await;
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
    let opened = open_or_init(&path, &account(), &keys, 2).await.unwrap();
    let core = VaultCore::open(opened, me(), clock());
    let id = core
        .input(&door(), new_entry(), secret(b"after-migration"))
        .await
        .unwrap();
    let l = core
        .lease(&runner(), id, Purpose::new("test.read").unwrap())
        .await
        .unwrap();
    assert_eq!(
        core.material(&l).await.unwrap().expose_secret(),
        b"after-migration"
    );
}
