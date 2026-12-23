//! The two-phase swap of a rotated file key and its recovery (W6 of the vault wave (a)+(b), the part that does not need the migration).
//!
//! Pattern: Write-ahead pointer swap – `vault.db` and `vault.key` are two files and two renames are never atomic together. So the NEW record is
//! written first as `vault.key.next` (step 1), then the new db is renamed over `vault.db` (step 2), then `vault.key.next` is renamed over `vault.key`
//! (step 3); the folder is flushed after each rename. A stop after any step leaves a state that [`settle`] reads with the one rule of `db_binding::judge`:
//! after step 1 the old key still names the old db (the stale next is removed, never promoted later: W3-M2); after step 2 the key is one generation
//! behind and the next record names the new db (the swap is FINISHED, not started over); after step 3 everything agrees.

use std::fs;
use std::path::Path;

use fs_vault_envelope::{DbBinding, KeyFileText};

use crate::db_binding::{StoredBinding, Verdict, judge};
use crate::key_file::{KeyFileError, KeyFolder, NEXT_FILE};

/// The name of the db file the new one replaces.
pub const DB_FILE: &str = "vault.db";
/// The name the new db has while it waits for step 2.
pub const NEW_DB_FILE: &str = "vault.db.new";

/// Step 1: write the new record as `vault.key.next`.
///
/// # Errors
/// [`KeyFileError::Io`].
pub fn write_next(folder: &KeyFolder, next: &KeyFileText) -> Result<(), KeyFileError> {
    folder.write(NEXT_FILE, next)
}

/// Step 2: the new db file (already complete and flushed) replaces `vault.db`.
///
/// # Errors
/// [`KeyFileError::Io`].
pub fn install_db(dir: &Path, new_db: &Path) -> Result<(), KeyFileError> {
    // The store uses a write-ahead log: a `-wal` or `-shm` of the OLD db next to the new file would be applied to it (W6-M1). Both stores are closed
    // and truncated by the caller first; a sidecar that is still there stops the swap.
    for sidecar in SIDECARS {
        for p in [
            sibling(&dir.join(DB_FILE), sidecar),
            sibling(new_db, sidecar),
        ] {
            // `symlink_metadata`, not `exists`: a dangling link answers false to `exists` and is still a sidecar (Advisor 1). An EMPTY plain file is the
            // closed, truncated log the engine leaves behind: it holds no frame and is removed; anything else stops the swap.
            match fs::symlink_metadata(&p) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Ok(m) if m.is_file() && m.len() == 0 => {
                    fs::remove_file(&p).map_err(|_| KeyFileError::Io)?;
                }
                _ => return Err(KeyFileError::Sidecar),
            }
        }
    }
    fs::rename(new_db, dir.join(DB_FILE)).map_err(|_| KeyFileError::Io)?;
    #[cfg(unix)]
    fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| KeyFileError::Io)?;
    Ok(())
}

const SIDECARS: [&str; 2] = ["-wal", "-shm"];

/// `<file><suffix>` next to `file` (`vault.db.new` + `-wal`).
fn sibling(file: &Path, suffix: &str) -> std::path::PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(suffix);
    std::path::PathBuf::from(name)
}

/// Step 3: `vault.key.next` becomes `vault.key`.
///
/// # Errors
/// [`KeyFileError::Io`].
pub fn finish(folder: &KeyFolder) -> Result<(), KeyFileError> {
    folder.promote_next()
}

/// The db and the key files live in ONE folder (the vault folder); `settle` removes the half-made new db from the folder of `folder`.
///
/// Read the state after a stop (or after a normal start) and make it consistent: `Ready` removes a stale `vault.key.next`, `FinishSwap` runs step 3,
/// `Refused` changes NOTHING. `next` is read only when the key alone does not name the db (it may cost a second prompt of the way; it is the rare path).
///
/// # Errors
/// [`KeyFileError::Io`] when the repair itself fails.
pub fn settle(
    folder: &KeyFolder,
    db: &StoredBinding,
    key: DbBinding,
    next: impl FnOnce() -> Option<DbBinding>,
) -> Result<Verdict, KeyFileError> {
    let first = judge(db, key, None);
    let verdict = if first == Verdict::Ready {
        first
    } else {
        judge(db, key, next())
    };
    match verdict {
        Verdict::Ready => {
            folder.remove(NEXT_FILE)?;
            // A stop in step 1 may also have left the half-made new db (W6-M3).
            for leftover in [NEW_DB_FILE, "vault.db.new-wal", "vault.db.new-shm"] {
                folder.remove(leftover)?;
            }
        }
        Verdict::FinishSwap => folder.promote_next()?,
        Verdict::Refused => {}
    }
    Ok(verdict)
}
