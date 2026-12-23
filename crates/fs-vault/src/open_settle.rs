//! The open when a rotation (a password change) was cut: `vault.key.next` beside `vault.key` (W6-M5 of the vault wave (a)+(b)).
//!
//! Pattern: Template method over the files, judged by the db – see [`settle_open`].

use std::path::Path;

use fs_vault_envelope::{Ask, KeyFileText, Unsealer};

use crate::key_file::{KeyFileError, KeyFolder, NEXT_FILE};
use crate::open::{OpenError, Opened};
use crate::open_record::{open_store, open_with, remove_half_made_db};
use crate::start_lock::StartLock;

fn key_file(e: KeyFileError) -> OpenError {
    OpenError::KeyFile(e)
}

/// Open with `vault.key`; a `vault.key.next` beside it means a rotation (a password change) was cut, and the open reads the stop (W6-M5).
///
/// Nothing is removed or promoted on a record that was not opened AND judged: the person's one password is tried on `vault.key` first. If it opens
/// the db, the next is stale (the change never reached the db) and goes. If it opens only `vault.key.next` and that names the db (one generation on),
/// the swap was cut after its second step and is FINISHED (promoted). The two answers that leave every file as it was: the NEW password while the db
/// is still old (`ChangeNotDone`), the OLD password while the db is already new (`PasswordChanged`).
pub(crate) async fn settle_open(
    path: &Path,
    folder: &KeyFolder,
    text: &KeyFileText,
    unsealer: &dyn Unsealer,
    ask: &dyn Ask,
    now: i64,
    lock: StartLock,
) -> Result<Opened, OpenError> {
    let Some(next) = folder.read(NEXT_FILE).map_err(key_file)? else {
        let opened = open_with(path, text, unsealer, ask, now, lock).await?;
        remove_half_made_db(folder)?;
        return Ok(opened);
    };
    // One question to the person, answered for both records.
    let ask = Remembered::new(ask);
    let parts = match open_store(path, text, unsealer, &ask, now).await {
        Ok(parts) => {
            let opened = parts.finish(lock).await?;
            folder.remove(NEXT_FILE).map_err(key_file)?;
            remove_half_made_db(folder)?;
            return Ok(opened);
        }
        Err(old) => match open_store(path, &next, unsealer, &ask, now).await {
            Ok(parts) => parts,
            Err(new) => return Err(stopped_rotation(old, new)),
        },
    };
    // The promote comes BEFORE `finish` on purpose: after it the folder is the finished state (`vault.key` = the new record, db = the new file, no
    // next), so a `finish` that fails (the entry pass) leaves a state the next open reads as plain Ready.
    folder.promote_next().map_err(key_file)?;
    parts.finish(lock).await
}

/// What the person is told when the typed password opened no record AND the db (nothing is changed in any of these cases). The two rotation words
/// are said ONLY for the db's own verdict (the key does not open it, or the binding does not name it); any other error (a damaged db, I/O) passes through.
fn stopped_rotation(old: OpenError, new: OpenError) -> OpenError {
    let verdict = |e: &OpenError| {
        matches!(
            e,
            OpenError::KeyWrong | OpenError::KeyFile(KeyFileError::Binding)
        )
    };
    match (old, new) {
        (OpenError::Unseal(_), new @ OpenError::Unseal(_)) => new,
        (OpenError::Unseal(_), new) if verdict(&new) => OpenError::ChangeNotDone,
        (OpenError::Unseal(_), new) => new,
        (old, OpenError::Unseal(_)) if verdict(&old) => OpenError::PasswordChanged,
        (old, _) => old,
    }
}

/// The person's answer, kept for the second record of one open: the person is asked once, never twice, and the answer is wiped on drop.
struct Remembered<'a> {
    inner: &'a dyn Ask,
    /// `None` = not asked yet; `Some(None)` = asked and no answer (the person is not asked a second time).
    kept: std::sync::OnceLock<Option<fs_vault_envelope::Passphrase>>,
}

impl<'a> Remembered<'a> {
    fn new(inner: &'a dyn Ask) -> Self {
        Self {
            inner,
            kept: std::sync::OnceLock::new(),
        }
    }
}

impl Ask for Remembered<'_> {
    fn passphrase(
        &self,
        purpose: fs_vault_envelope::Purpose,
    ) -> Option<fs_vault_envelope::Passphrase> {
        self.kept
            .get_or_init(|| self.inner.passphrase(purpose))
            .as_ref()
            .and_then(|p| fs_vault_envelope::Passphrase::new(p.expose().to_owned()))
    }
}
