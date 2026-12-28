//! W2 of the vault wave (a)+(b): `vault.key` on disk (atomic write, 0600, trust checks before any read, temp cleanup).

use fs_vault_envelope::key_file::{KEY_FILE, KeyFileError, KeyFolder, NEXT_FILE};
use fs_vault_envelope::{KeyFileText, Sealed, SealedIdentity};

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

fn text(n: u8) -> KeyFileText {
    KeyFileText {
        way: "passphrase".to_owned(),
        identity: SealedIdentity::from_bytes(vec![n; 8]),
        payload: Sealed::from_bytes(vec![n; 16]),
        counter: counter(),
    }
}

#[test]
fn a_written_file_reads_back_and_a_missing_one_is_none() {
    let dir = tempfile::tempdir().unwrap();
    let folder = KeyFolder::new(dir.path());
    assert_eq!(folder.read(KEY_FILE), Ok(None));
    folder.write(KEY_FILE, &text(1)).unwrap();
    assert_eq!(folder.read(KEY_FILE).unwrap(), Some(text(1)));
    folder.write(KEY_FILE, &text(2)).unwrap();
    assert_eq!(folder.read(KEY_FILE).unwrap(), Some(text(2)));
}

#[cfg(unix)]
#[test]
fn the_file_is_private_and_no_temp_file_is_left() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let folder = KeyFolder::new(dir.path());
    folder.write(KEY_FILE, &text(1)).unwrap();
    let mode = std::fs::metadata(dir.path().join(KEY_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 1, "{names:?}");
}

#[cfg(unix)]
#[test]
fn a_file_others_can_read_or_write_is_untrusted_before_it_is_read() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let folder = KeyFolder::new(dir.path());
    folder.write(KEY_FILE, &text(1)).unwrap();
    for mode in [0o640, 0o604, 0o660, 0o666, 0o644] {
        std::fs::set_permissions(
            dir.path().join(KEY_FILE),
            std::fs::Permissions::from_mode(mode),
        )
        .unwrap();
        assert_eq!(
            folder.read(KEY_FILE),
            Err(KeyFileError::Untrusted),
            "mode {mode:o}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_link_or_a_folder_in_its_place_is_untrusted() {
    let dir = tempfile::tempdir().unwrap();
    let folder = KeyFolder::new(dir.path());
    folder.write(NEXT_FILE, &text(1)).unwrap();
    std::os::unix::fs::symlink(dir.path().join(NEXT_FILE), dir.path().join(KEY_FILE)).unwrap();
    assert_eq!(folder.read(KEY_FILE), Err(KeyFileError::Untrusted));
    std::fs::remove_file(dir.path().join(KEY_FILE)).unwrap();
    std::fs::create_dir(dir.path().join(KEY_FILE)).unwrap();
    assert_eq!(folder.read(KEY_FILE), Err(KeyFileError::Untrusted));
}

#[test]
fn a_file_of_the_wrong_shape_or_size_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let folder = KeyFolder::new(dir.path());
    folder.write(KEY_FILE, &text(1)).unwrap();
    let path = dir.path().join(KEY_FILE);
    std::fs::write(&path, "not a record\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(folder.read(KEY_FILE), Err(KeyFileError::Shape));
    std::fs::write(&path, "x".repeat(fs_vault_envelope::FILE_MAX + 1)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(folder.read(KEY_FILE), Err(KeyFileError::Untrusted));
}

#[test]
fn promote_next_replaces_the_record_and_clean_removes_only_temp_files() {
    let dir = tempfile::tempdir().unwrap();
    let folder = KeyFolder::new(dir.path());
    folder.write(KEY_FILE, &text(1)).unwrap();
    folder.write(NEXT_FILE, &text(2)).unwrap();
    std::fs::write(dir.path().join("vault.key.tmp-dead"), "x").unwrap();
    std::fs::write(dir.path().join("vault.db"), "db").unwrap();
    assert_eq!(folder.clean_temps(), Ok(1));
    assert!(dir.path().join("vault.db").exists());
    assert!(dir.path().join(NEXT_FILE).exists());
    folder.promote_next().unwrap();
    assert_eq!(folder.read(KEY_FILE).unwrap(), Some(text(2)));
    assert_eq!(folder.read(NEXT_FILE), Ok(None));
}

#[cfg(unix)]
#[test]
fn a_fifo_in_its_place_is_untrusted_and_does_not_block() {
    let dir = tempfile::tempdir().unwrap();
    let folder = KeyFolder::new(dir.path());
    let made = std::process::Command::new("mkfifo")
        .arg(dir.path().join(KEY_FILE))
        .status()
        .is_ok_and(|s| s.success());
    if !made {
        return; // no mkfifo on this machine: the row cannot run here
    }
    assert_eq!(folder.read(KEY_FILE), Err(KeyFileError::Untrusted));
}
