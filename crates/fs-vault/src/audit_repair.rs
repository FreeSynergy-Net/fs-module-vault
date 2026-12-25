//! The person's repair of a broken audit chain (K-26): the open refuses a vault whose chain does not verify, so this is the one way back in.
//!
//! Pattern: Command (a person's act with its own proof). It runs the way the open does (the start lock, the way's own proof of the person: the
//! password), opens the file WITHOUT the chain check, moves the lines after the last good one aside as evidence, goes on from the last good line with
//! one `audit-broken` line, and gives back what it did. It is a library function with no word on any door: a runner, an AI seat or a module cannot
//! reach it (the contract's action set is closed and has no such word; a word for the person's own surface is a card).

use std::path::Path;
use std::time::Duration;

use fs_vault_envelope::{Ask, Unsealer};

use crate::audit_chain::{Repaired, mend_log};
use crate::key_file::{KEY_FILE, KeyFolder};
use crate::open::OpenError;
use crate::open_record::open_store;
use crate::start_lock::StartLock;

/// Mend the audit chain of the vault at `path`.
///
/// # Errors
/// [`OpenError`]: the same refusals as the open for a missing vault, a missing key file, a wrong password, a busy start; `Store("damaged row")` when
/// the repair itself fails (nothing is changed then).
pub async fn repair_audit(
    path: &Path,
    unsealer: &dyn Unsealer,
    ask: &dyn Ask,
    now: i64,
    wait: Duration,
) -> Result<Repaired, OpenError> {
    let dir = path
        .parent()
        .ok_or_else(|| OpenError::Io("no folder".into()))?;
    let lock = StartLock::acquire(path, wait).await?;
    let text = KeyFolder::new(dir)
        .read(KEY_FILE)
        .map_err(OpenError::KeyFile)?
        .ok_or(OpenError::KeyFileMissing)?;
    let parts = open_store(path, &text, unsealer, ask, now).await?;
    // The count of the db against the count of `vault.key` is judged as at the open (without the chain, which is what is broken).
    let done = async {
        let mirror = parts.settle(None).await?;
        mend_log(&parts.store, &parts.seal, &mirror, now).await
    }
    .await
    .map_err(|_| OpenError::Store("damaged row".into()));
    drop(lock);
    done
}
