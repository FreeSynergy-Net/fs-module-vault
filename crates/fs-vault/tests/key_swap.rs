//! The two-phase swap of the file key: a stop after each of the three steps is read and repaired by `settle` (W3-M2: a stale next is removed, a
//! half swap is finished, a stranger changes nothing). The files are small texts; the db files stand in with their binding.
use fs_kernel_types::ObjectId;
use fs_vault::db_binding::{StoredBinding, Verdict};
use fs_vault::key_file::{KEY_FILE, KeyFolder, NEXT_FILE};
use fs_vault::key_swap::{DB_FILE, finish, install_db, settle, write_next};
use fs_vault_envelope::{DbBinding, KeyFileText, Sealed, SealedIdentity};

fn b(id: u8, generation: u64) -> DbBinding {
    DbBinding {
        id: ObjectId([id; 16]),
        generation,
    }
}

/// The same counter line every time (a text compares equal to itself): made once under a throw-away identity.
fn counter() -> fs_vault_envelope::RecordCounter {
    static LINE: std::sync::OnceLock<fs_vault_envelope::RecordCounter> = std::sync::OnceLock::new();
    *LINE.get_or_init(|| {
        fs_vault_envelope::RecordCounter::make(
            &fs_vault_envelope::VaultIdentity::generate(),
            b"db",
            0,
            0,
        )
        .unwrap()
    })
}

fn text(generation: u8) -> KeyFileText {
    KeyFileText {
        way: "passphrase".to_owned(),
        identity: SealedIdentity::from_bytes(vec![generation; 8]),
        payload: Sealed::from_bytes(vec![generation; 16]),
        counter: counter(),
    }
}

/// A folder as it is before a rotation: `vault.db` (generation 4) and `vault.key` (generation 4), plus the new db file waiting.
fn before() -> (tempfile::TempDir, KeyFolder) {
    let dir = tempfile::tempdir().unwrap();
    let folder = KeyFolder::new(dir.path());
    std::fs::write(dir.path().join(DB_FILE), "old db").unwrap();
    std::fs::write(dir.path().join("vault.db.new"), "new db").unwrap();
    folder.write(KEY_FILE, &text(4)).unwrap();
    (dir, folder)
}

fn read_db(dir: &std::path::Path) -> String {
    std::fs::read_to_string(dir.join(DB_FILE)).unwrap()
}

#[test]
fn a_stop_after_step_one_keeps_the_old_pair_and_removes_the_stale_next() {
    let (dir, folder) = before();
    write_next(&folder, &text(5)).unwrap();
    std::fs::write(dir.path().join("vault.db.new-wal"), "log").unwrap();
    // The db still says generation 4: the old key names it.
    let v = settle(&folder, &StoredBinding::of(b(1, 4)), b(1, 4), || {
        panic!("the key alone names the db: the next is not even read")
    })
    .unwrap();
    assert_eq!(v, Verdict::Ready);
    assert_eq!(folder.read(NEXT_FILE), Ok(None), "the stale next is gone");
    assert!(
        !dir.path().join("vault.db.new").exists(),
        "the half-made new db is gone (W6-M3)"
    );
    assert!(!dir.path().join("vault.db.new-wal").exists());
    assert_eq!(folder.read(KEY_FILE).unwrap(), Some(text(4)));
    assert_eq!(read_db(dir.path()), "old db");
}

#[test]
fn a_stop_after_step_two_is_finished_not_started_over() {
    let (dir, folder) = before();
    write_next(&folder, &text(5)).unwrap();
    install_db(dir.path(), &dir.path().join("vault.db.new")).unwrap();
    // The db says generation 5, vault.key still 4, vault.key.next names generation 5.
    let v = settle(&folder, &StoredBinding::of(b(1, 5)), b(1, 4), || {
        Some(b(1, 5))
    })
    .unwrap();
    assert_eq!(v, Verdict::FinishSwap);
    assert_eq!(folder.read(KEY_FILE).unwrap(), Some(text(5)));
    assert_eq!(folder.read(NEXT_FILE), Ok(None));
    assert_eq!(read_db(dir.path()), "new db");
}

#[test]
fn a_stop_after_step_three_is_a_plain_start() {
    let (dir, folder) = before();
    write_next(&folder, &text(5)).unwrap();
    install_db(dir.path(), &dir.path().join("vault.db.new")).unwrap();
    finish(&folder).unwrap();
    let v = settle(&folder, &StoredBinding::of(b(1, 5)), b(1, 5), || None).unwrap();
    assert_eq!(v, Verdict::Ready);
    assert_eq!(folder.read(KEY_FILE).unwrap(), Some(text(5)));
    assert_eq!(read_db(dir.path()), "new db");
}

#[test]
fn a_stranger_or_an_old_key_changes_nothing() {
    let (dir, folder) = before();
    write_next(&folder, &text(5)).unwrap();
    install_db(dir.path(), &dir.path().join("vault.db.new")).unwrap();
    // A key of another db, and a key two generations behind: refused, and nothing on disk moves.
    for key in [b(2, 4), b(1, 3)] {
        let v = settle(&folder, &StoredBinding::of(b(1, 5)), key, || Some(b(1, 5))).unwrap();
        assert_eq!(v, Verdict::Refused);
        assert_eq!(folder.read(KEY_FILE).unwrap(), Some(text(4)));
        assert_eq!(folder.read(NEXT_FILE).unwrap(), Some(text(5)));
    }
    // A next of the wrong generation does not finish the swap either.
    let v = settle(&folder, &StoredBinding::of(b(1, 5)), b(1, 4), || {
        Some(b(1, 6))
    })
    .unwrap();
    assert_eq!(v, Verdict::Refused);
}

#[test]
fn a_sidecar_of_either_db_stops_the_swap_and_nothing_moves() {
    for sidecar in [
        "vault.db-wal",
        "vault.db-shm",
        "vault.db.new-wal",
        "vault.db.new-shm",
    ] {
        let (dir, folder) = before();
        write_next(&folder, &text(5)).unwrap();
        std::fs::write(dir.path().join(sidecar), "log").unwrap();
        let r = install_db(dir.path(), &dir.path().join("vault.db.new"));
        assert_eq!(
            r,
            Err(fs_vault::key_file::KeyFileError::Sidecar),
            "{sidecar}"
        );
        assert_eq!(read_db(dir.path()), "old db");
        assert!(dir.path().join("vault.db.new").exists());
    }
}

#[cfg(unix)]
#[test]
fn a_dangling_link_in_the_place_of_a_sidecar_stops_the_swap() {
    let (dir, folder) = before();
    write_next(&folder, &text(5)).unwrap();
    std::os::unix::fs::symlink("/nonexistent/x", dir.path().join("vault.db-wal")).unwrap();
    let r = install_db(dir.path(), &dir.path().join("vault.db.new"));
    assert_eq!(r, Err(fs_vault::key_file::KeyFileError::Sidecar));
}
