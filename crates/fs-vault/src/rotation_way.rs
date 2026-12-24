//! The password change of a RUNNING core on a record vault (H2 of the vault wave (a)+(b); JOINT answer of Advisor 3 + 4, 24.12.2026, option A).
//!
//! Pattern: Strategy (`RotationWay` is the `WayChanger` of a record vault) + Capability (`LockOutProof`: only the core mints it, and only by raising
//! its one-way locked flag). The core's `change_way` verb holds the core's turn for the whole act, so every other verb waits (the drain) and the
//! expiry sweep too. Inside it: the checked prepare while the vault serves, then the lock-out, then the marker is read again (a difference = abort,
//! the old pair stays), the old log is truncated, and the three swap steps run. The caller answers "changed" only after the last step returned Ok.
//!
//! After the swap NOTHING may drop or close an old store clone (a late close or checkpoint could write an old `-wal` beside the new `vault.db`):
//! the service ends the PROCESS right after the answer. Honest limit: the old identity and file key held by the seal of the old connections are
//! freed only by that exit; this module wipes nothing it does not own.
//!
//! The owners of an old-store `Arc` in a running service are exactly three, all inside the core: the repository (`V5Entries`), the audit sink
//! (`StoreAudit`) and this changer (`RotationWay::src`). The core keeps them in `Held` and forgets them when it is locked out; the service holds
//! none (a row greps its sources). After the lock-out every verb, the lock and the sweep answer `locked` before any read or write (`VaultCore::turn`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fs_vault_envelope::{Ask, Unsealer};

use crate::compaction::change_marker;
use crate::db_binding;
use crate::key_file::{KeyFileError, KeyFolder};
use crate::key_swap::{finish, install_db, write_next};
use crate::rotation::{AskedNew, Prepared, RotationSource, ask_new_password, build_asked};
use crate::store_v5::V5Entries;
use crate::way_change::{AskedWay, ChangeRefusal, NewPasswordRule, WayChanger};

/// The core is locked out for good in this process: no verb and no sweep writes any more. Only the core makes one.
pub struct LockOutProof(());

/// What a changer may ask of the core it runs inside: is it open, and lock it out for good (one way).
pub trait CoreSwitch {
    /// Whether the core still answers.
    fn is_open(&self) -> bool;
    /// Raise the one-way locked flag and prove it.
    fn lock_out(&self) -> LockOutProof;
}

impl LockOutProof {
    /// A proof for the rows of the swap (feature `testing` only, never in a service build).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn for_tests() -> Self {
        Self(())
    }

    /// Only [`crate::VaultCore`] calls this, from inside its `change_way` turn.
    pub(crate) fn raised() -> Self {
        Self(())
    }
}

/// Why the swap stopped: nothing of the old pair was changed (`NotChanged`), or a rename happened and the next open must settle it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapStop {
    /// Before the first rename: the old pair stays, the new db is removed.
    NotChanged,
    /// At or after the first rename: the next open settles it (`open_settle`).
    Interrupted,
}

/// The swap into a core that is LOCKED OUT: `proof` stands in for the strong-count rule of `commit`. The marker and the binding are read again first
/// (a write that got in before the flag, or a pair of another file, aborts).
///
/// # Errors
/// [`SwapStop`]; on `NotChanged` the new db is removed.
pub async fn commit_locked(
    src: &RotationSource,
    path: &Path,
    prepared: Prepared,
    _proof: LockOutProof,
) -> Result<(), SwapStop> {
    let dir = path.parent().ok_or(SwapStop::NotChanged)?;
    let undo = |s: SwapStop| {
        let _ = std::fs::remove_file(prepared.new_db());
        s
    };
    let same = db_binding::read(&src.store).await.ok().flatten().as_ref() == Some(prepared.from());
    let unchanged = change_marker(&src.store).await.ok().as_ref() == Some(prepared.marker());
    if !(same && unchanged) {
        return Err(undo(SwapStop::NotChanged));
    }
    let truncated = V5Entries::new(src.store.clone(), src.seal.clone())
        .settle_log()
        .await;
    let folder = KeyFolder::new(dir);
    if !truncated || write_next(&folder, prepared.next()).is_err() {
        return Err(undo(SwapStop::NotChanged));
    }
    match install_db(dir, prepared.new_db()) {
        Ok(()) => {}
        // A sidecar that is not empty stops BEFORE the rename; any other failure may have renamed: the next open settles.
        Err(KeyFileError::Sidecar) => return Err(undo(SwapStop::NotChanged)),
        Err(_) => return Err(SwapStop::Interrupted),
    }
    finish(&folder).map_err(|_| SwapStop::Interrupted)
}

/// The changer of a record vault: all the floors, the lock-out, the swap.
pub struct RotationWay {
    src: RotationSource,
    path: PathBuf,
    ways: (Arc<dyn Unsealer>, Arc<dyn Unsealer>),
    ask: Arc<dyn Ask>,
    rule: NewPasswordRule,
    limit: Duration,
}

impl RotationWay {
    /// `ways` = (the way that opened the vault, the way the new password is sealed by), asking through `ask`.
    #[must_use]
    pub fn new(
        src: RotationSource,
        path: PathBuf,
        ways: (Arc<dyn Unsealer>, Arc<dyn Unsealer>),
        ask: Arc<dyn Ask>,
        rule: NewPasswordRule,
        limit: Duration,
    ) -> Self {
        Self {
            src,
            path,
            ways,
            ask,
            rule,
            limit,
        }
    }
}

#[async_trait(?Send)]
impl WayChanger for RotationWay {
    /// Never used by the core (it calls `change_locking`): a rotation needs the core to lock out.
    async fn change(&self, _open: &dyn Fn() -> bool) -> Result<(), ChangeRefusal> {
        Err(ChangeRefusal::NotChangeable)
    }

    async fn change_locking(&self, core: &dyn CoreSwitch) -> Result<(), ChangeRefusal> {
        let asked = self.ask_password().await?;
        self.swap(asked, core).await
    }

    /// The prompt, outside the core's turn (K1): nothing is read from the file but the record, nothing is written.
    async fn ask_new(&self) -> Result<Option<Box<dyn AskedWay + '_>>, ChangeRefusal> {
        let asked = self.ask_password().await?;
        Ok(Some(Box::new(Asked { way: self, asked })))
    }
}

impl RotationWay {
    async fn ask_password(&self) -> Result<AskedNew, ChangeRefusal> {
        ask_new_password(
            &self.src,
            (Arc::clone(&self.ways.0), Arc::clone(&self.ways.1)),
            Arc::clone(&self.ask),
            self.rule,
            self.limit,
        )
        .await
    }

    /// The copy, the lock-out and the swap, inside the turn.
    async fn swap(&self, asked: AskedNew, core: &dyn CoreSwitch) -> Result<(), ChangeRefusal> {
        let now = fs_objects::v5::Clock::system().now();
        // The core may have been locked while the person typed: nothing is built then.
        if !core.is_open() {
            return Err(ChangeRefusal::Locked);
        }
        let prepared = build_asked(&self.src, &self.path, asked, now).await?;
        if !core.is_open() {
            let _ = std::fs::remove_file(prepared.new_db());
            return Err(ChangeRefusal::Locked);
        }
        let proof = core.lock_out();
        commit_locked(&self.src, &self.path, prepared, proof)
            .await
            .map_err(|stop| match stop {
                SwapStop::NotChanged => ChangeRefusal::NotChanged,
                SwapStop::Interrupted => ChangeRefusal::Interrupted,
            })
    }
}

/// The person has typed the new password; the rest of the change runs inside the turn.
struct Asked<'a> {
    way: &'a RotationWay,
    asked: AskedNew,
}

#[async_trait(?Send)]
impl AskedWay for Asked<'_> {
    async fn change_locking(self: Box<Self>, core: &dyn CoreSwitch) -> Result<(), ChangeRefusal> {
        let Self { way, asked } = *self;
        way.swap(asked, core).await
    }
}
