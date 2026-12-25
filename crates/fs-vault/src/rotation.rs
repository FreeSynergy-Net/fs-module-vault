//! The first half of a password change for a record vault: the NEW pair, made beside the old one (H3a package 2 of the vault wave (a)+(b)).
//!
//! Pattern: Copy-and-swap, first half – [`prepare_change`] asks the person for the new password FIRST (R4: cancel or timeout leaves every file as it
//! was), then makes a new identity, a new file key and the record of the NEXT generation, and copies every row of the open vault into a new file
//! `vault.db.new` (`compaction::copy_into`: the keys of the values are wrapped to the new identity, the binding row says generation + 1). It writes
//! no `vault.key.next` and renames nothing: the swap (`key_swap::{write_next, install_db, finish}`) belongs to whoever has closed the old store (R2).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fs_vault_envelope::{Ask, KeyFileText, Proof, UnsealRefusal, Unsealer};

use crate::compaction::{ChangeMarker, change_marker};
use crate::db_binding::{self, StoredBinding};
use crate::door::AccessName;
use crate::key_file::KeyFolder;
use crate::key_swap::{finish, install_db, write_next};
use crate::open::{OpenError, Opened};
use crate::proof::{Spent, Verb};
pub use crate::rotation_source::RotationSource;
use crate::seal::SealStop;
use crate::seal::ValueSeal;
use crate::store_v5::V5Entries;
use crate::way_change::{ChangeRefusal, NewPasswordRule};
use crate::way_check::CheckedNew;

/// The new pair, ready for the swap: the new record text (to be written as `vault.key.next`) and the new db (`vault.db.new`, closed, log truncated).
///
/// Pattern: Capability (private fields) – only `prepare_change` (and `prepare_unchecked` under `testing`) makes one, from an open vault; `commit`
/// swaps it in only into THAT vault, unchanged since (M3). The getters only read.
pub struct Prepared {
    /// The record the next `vault.key` will hold: the NEW identity sealed by the new way, the record of generation + 1.
    next: KeyFileText,
    /// The new db file, complete and closed.
    new_db: PathBuf,
    /// What the old file looked like when it was copied; `commit` refuses when it looks different (a write in between would be lost).
    marker: ChangeMarker,
    /// The binding row of the OLD file the copy was made from: `commit` refuses a `Prepared` of another vault (K6).
    from: StoredBinding,
}

impl Prepared {
    /// Only the builder makes one.
    pub(super) fn made(
        next: KeyFileText,
        new_db: PathBuf,
        marker: ChangeMarker,
        from: StoredBinding,
    ) -> Self {
        Self {
            next,
            new_db,
            marker,
            from,
        }
    }

    pub(crate) fn marker(&self) -> &ChangeMarker {
        &self.marker
    }

    pub(crate) fn from(&self) -> &StoredBinding {
        &self.from
    }

    /// The record the next `vault.key` will hold.
    #[must_use]
    pub fn next(&self) -> &KeyFileText {
        &self.next
    }

    /// The new db file.
    #[must_use]
    pub fn new_db(&self) -> &Path {
        &self.new_db
    }
}

/// The checked first half: everything the password change of the old doors holds to (JOINT 5, M1 of the row on 6184e243). Nothing is written before
/// the new password is typed, accepted and sealed.
///
/// Floors, in order: the proof is for exactly this act (`Verb::ChangeWay` on the vault itself for `door`); both ways prove knowledge (a change to a
/// way that proves nothing would be a silent downgrade); the new password meets `rule` (the floor in code) and is not the old one; the whole prompt
/// ends within `limit`.
///
/// # Errors
/// [`ChangeRefusal`]; every refusal leaves every file as it was.
#[allow(clippy::too_many_arguments)]
pub async fn prepare_change(
    opened: &Opened,
    path: &Path,
    proof: Spent,
    door: &AccessName,
    ways: (Arc<dyn Unsealer>, Arc<dyn Unsealer>),
    ask: Arc<dyn Ask>,
    rule: NewPasswordRule,
    limit: Duration,
    now: i64,
) -> Result<Prepared, ChangeRefusal> {
    proof
        .check(Verb::ChangeWay, None, Some(door))
        .map_err(|_| ChangeRefusal::NoProof)?;
    let src = opened.rotation_source();
    prepare_floors(&src, path, ways, ask, rule, limit, now).await
}

/// The floors and the prompt of [`prepare_change`] without the proof: for the changer of a RUNNING core, whose `change_way` verb has spent the proof
/// before it calls the changer.
///
/// # Errors
/// [`ChangeRefusal`]; every refusal leaves every file as it was.
pub(crate) async fn prepare_floors(
    src: &RotationSource,
    path: &Path,
    ways: (Arc<dyn Unsealer>, Arc<dyn Unsealer>),
    ask: Arc<dyn Ask>,
    rule: NewPasswordRule,
    limit: Duration,
    now: i64,
) -> Result<Prepared, ChangeRefusal> {
    let asked = ask_new_password(src, ways, ask, rule, limit).await?;
    build_asked(src, path, asked, now).await
}

/// The new identity, sealed by the new way under the password the person typed: the part of a change that waits for the person. It reads the old
/// record only for the floors and writes nothing, so it can run while the vault serves (K1).
pub(crate) struct AskedNew {
    new_seal: Arc<ValueSeal>,
    sealed: fs_vault_envelope::SealedIdentity,
    way: String,
}

/// The floors and the prompt (see [`prepare_floors`]); nothing is written.
///
/// # Errors
/// [`ChangeRefusal`].
pub(crate) async fn ask_new_password(
    src: &RotationSource,
    ways: (Arc<dyn Unsealer>, Arc<dyn Unsealer>),
    ask: Arc<dyn Ask>,
    rule: NewPasswordRule,
    limit: Duration,
) -> Result<AskedNew, ChangeRefusal> {
    let (old_way, new_way) = ways;
    if old_way.proves() < Proof::Knowledge || new_way.proves() < Proof::Knowledge {
        return Err(ChangeRefusal::NotChangeable);
    }
    let text = &src.record;
    // K5: the way that opened the vault is the way of its record; else the same-as-old probe could never match.
    if old_way.key() != text.way {
        return Err(ChangeRefusal::NotChangeable);
    }
    let refused = Arc::new(Mutex::new(None));
    let checked: Arc<dyn Ask> = Arc::new(CheckedNew::new(
        ask,
        rule,
        old_way,
        text.identity.clone(),
        Arc::clone(&refused),
    ));
    let new_seal = Arc::new(ValueSeal::generate());
    let sealed = Arc::clone(&new_seal)
        .seal_off_thread(Arc::clone(&new_way), checked, limit)
        .await;
    let sealed = match sealed {
        Ok(sealed) => sealed,
        Err(SealStop::Timeout) => return Err(ChangeRefusal::TimedOut),
        Err(SealStop::Failed(OpenError::Unseal(UnsealRefusal::Unavailable))) => {
            return Err(ChangeRefusal::Unreachable);
        }
        Err(SealStop::Failed(_)) => {
            return Err(refused
                .lock()
                .ok()
                .and_then(|slot| *slot)
                .unwrap_or(ChangeRefusal::Store));
        }
    };
    Ok(AskedNew {
        new_seal,
        sealed,
        way: new_way.key().to_owned(),
    })
}

/// The second part: the new pair from the vault as it is now (copy of every row). Run it INSIDE the core's turn, so no write comes between the
/// copy and the swap.
///
/// # Errors
/// [`ChangeRefusal::Store`].
pub(crate) async fn build_asked(
    src: &RotationSource,
    path: &Path,
    asked: AskedNew,
    now: i64,
) -> Result<Prepared, ChangeRefusal> {
    crate::rotation_build::build(src, path, &asked.new_seal, asked.sealed, &asked.way, now)
        .await
        .map_err(|_| ChangeRefusal::Store)
}

/// Without the floors, for the rows of the swap and the recovery (feature `testing` only, never in a service build): the new password is asked
/// inline through `ask`.
///
/// # Errors
/// See [`build`]'s refusals; `Unseal` when the way refuses to seal.
#[cfg(any(test, feature = "testing"))]
pub async fn prepare_unchecked(
    opened: &Opened,
    path: &Path,
    new_way: &dyn Unsealer,
    ask: &dyn Ask,
    now: i64,
) -> Result<Prepared, OpenError> {
    let new_seal = ValueSeal::generate();
    let sealed = new_seal.seal_identity(new_way, ask)?;
    let src = opened.rotation_source();
    crate::rotation_build::build(&src, path, &new_seal, sealed, new_way.key(), now).await
}

/// The second half of a password change: the swap, under the lock-out (A of JOINT 5). It CONSUMES the [`Opened`]: no core runs on it any more.
///
/// R2: every clone of the old store must be gone (`strong_count == 1`), else nothing is swapped and the new db is removed; the old log is truncated
/// before the old store closes. Then the three steps of `key_swap` run; the start lock is released at the end (R3: a fresh open can run) and the old
/// identity and file key are wiped with the dropped seal (R5). After `Ok` the vault is LOCKED: it is opened again with the NEW password.
///
/// # Errors
/// `Store("store in use")` when a clone of the store is still alive, `Store("log not truncated")`, `KeyFile(..)`/`Io` for a failed step. After a failure
/// before the first rename nothing of the old pair is changed; after a failed rename the next open settles the stop (`open_settle`).
pub async fn commit(opened: Opened, path: &Path, prepared: Prepared) -> Result<(), OpenError> {
    let dir = path
        .parent()
        .ok_or_else(|| OpenError::Io("no folder".into()))?;
    let (store, seal, lock, mirror) = opened.into_parts();
    // The mirror holds a clone of the seal: it goes first, or the count below would never be one.
    drop(mirror);
    let undo = |e: OpenError| {
        let _ = std::fs::remove_file(&prepared.new_db);
        e
    };
    if Arc::strong_count(&store) != 1 || Arc::strong_count(&seal) != 1 {
        return Err(undo(OpenError::Store("store in use".into())));
    }
    // The entries view is a temporary clone: it is dropped before the store closes.
    let truncated = V5Entries::new(store.clone(), seal.clone())
        .settle_log()
        .await;
    if !truncated {
        return Err(undo(OpenError::Store("log not truncated".into())));
    }
    // M2: a write between `prepare` and now is not in the new file; K6: this `Prepared` was made from THIS file.
    let same_file = db_binding::read(&store).await.ok().flatten().as_ref() == Some(&prepared.from);
    let unchanged = change_marker(&store).await.ok().as_ref() == Some(&prepared.marker);
    if !(same_file && unchanged) {
        return Err(undo(OpenError::Store("changed since prepared".into())));
    }
    drop((store, seal));
    let folder = KeyFolder::new(dir);
    write_next(&folder, &prepared.next).map_err(|e| undo(OpenError::KeyFile(e)))?;
    install_db(dir, &prepared.new_db).map_err(OpenError::KeyFile)?;
    finish(&folder).map_err(OpenError::KeyFile)?;
    drop(lock);
    Ok(())
}
