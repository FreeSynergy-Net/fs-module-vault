//! The mirror of the write counter in `vault.key` (K-25): after the db has committed count `n`, the same count is written beside the sealed payload.
//!
//! Pattern: Write-behind mirror with a high-water mark – the db is written FIRST, so the record can only be behind the db (by one in a cut between the two
//! steps), never ahead of it; the open settles a record that is one behind and refuses everything else. The mirror never runs the KDF of the way: the counter
//! line carries a MAC under a key derived from the identity the core already holds. Writes are made one at a time and never go backwards. A write that fails
//! refuses every later counted write (fail closed) until the next open settles it.

use std::path::Path;
use std::sync::{Arc, Mutex};

use fs_vault_envelope::KeyFileText;

use crate::key_file::{KEY_FILE, KeyFolder};
use crate::repository::RepoError;
use crate::seal::ValueSeal;

struct Inner {
    text: KeyFileText,
    last: u64,
    failed: bool,
}

/// The counter line of `vault.key` for one open vault.
pub struct RecordMirror {
    folder: KeyFolder,
    seal: Arc<ValueSeal>,
    db: String,
    generation: u64,
    inner: Mutex<Inner>,
}

impl RecordMirror {
    /// The mirror over the record `text` the open used, at count `last` (what the record said, or what the open settled it to).
    #[must_use]
    pub(crate) fn new(
        dir: &Path,
        seal: Arc<ValueSeal>,
        text: KeyFileText,
        db: String,
        generation: u64,
        last: u64,
    ) -> Self {
        Self {
            folder: KeyFolder::new(dir),
            seal,
            db,
            generation,
            inner: Mutex::new(Inner {
                text,
                last,
                failed: false,
            }),
        }
    }

    /// Refuse a counted write when an earlier write of the record failed.
    ///
    /// # Errors
    /// `Store("damaged row")`.
    pub(crate) fn ready(&self) -> Result<(), RepoError> {
        let inner = self.inner.lock().map_err(|_| crate::row_shape::damaged())?;
        if inner.failed {
            Err(crate::row_shape::damaged())
        } else {
            Ok(())
        }
    }

    /// Write count `value` into `vault.key` (atomic replace: temp file, flush, rename, flush of the folder). A lower or equal value changes nothing.
    ///
    /// # Errors
    /// `Store("damaged row")`; the mirror then refuses further counted writes.
    pub(crate) fn record(&self, value: u64) -> Result<(), RepoError> {
        let mut inner = self.inner.lock().map_err(|_| crate::row_shape::damaged())?;
        if value <= inner.last {
            return Ok(());
        }
        let mut text = inner.text.clone();
        let done = self
            .seal
            .record_counter(&self.db, self.generation, value)
            .and_then(|counter| {
                text.counter = counter;
                self.folder
                    .write(KEY_FILE, &text)
                    .map_err(|_| crate::row_shape::damaged())
            });
        match done {
            Ok(()) => {
                inner.text = text;
                inner.last = value;
                Ok(())
            }
            Err(e) => {
                inner.failed = true;
                Err(e)
            }
        }
    }
}
