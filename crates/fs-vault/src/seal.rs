//! The vault's own seal: the age identity and the envelope that seals and opens one value.
//!
//! Pattern: Adapter – `ValueSeal` puts the `ValueEnvelope` (age v1, `fs-vault-envelope`) behind the repository; the
//! repository tells it "seal this under this binding" and gets a yes or a refusal, it never looks inside.
//!
//! Home of the identity: the table `vault_identity` holds it ONLY sealed by the active `Unsealer` (passphrase: age
//! scrypt; keyring: the key store object), never in the clear, so the ciphertext and the thing that opens it are not
//! both in the file (M3a). The way and the person come in from outside: no stdin, environment or prompt in here.

use std::fmt;
use std::sync::Arc;

use fs_objects::v5::Store;
use fs_objects::v5::codec::{get_text, text};
use fs_vault_envelope::{
    AgeEnvelope, Ask, Binding, Recipient, Refusal as EnvelopeRefusal, Sealed, SealedIdentity,
    UnsealRefusal, Unsealer, ValueEnvelope, VaultIdentity,
};

use crate::hex;
use crate::open::OpenError;
use crate::repository::{RepoError, Value};

mod entry;
mod record;

const SLOT: &str = "value-seal";

/// The identity of this vault file and the envelope that uses it. Never prints a key.
pub struct ValueSeal {
    identity: VaultIdentity,
    recipient: Recipient,
    envelope: AgeEnvelope,
}

impl fmt::Debug for ValueSeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ValueSeal(<hidden>)")
    }
}

impl ValueSeal {
    fn new(identity: VaultIdentity) -> Self {
        Self {
            recipient: identity.to_recipient(),
            identity,
            envelope: AgeEnvelope,
        }
    }

    /// Open `sealed` and check it is `bind`.
    ///
    /// # Errors
    /// `Mismatch` for a value of another entry or another version; `Store` (no detail) for anything else.
    pub(crate) fn open(&self, bind: Binding, sealed: &Sealed) -> Result<Value, RepoError> {
        self.envelope
            .open(bind, sealed, &self.identity)
            .map_err(|r| match r {
                EnvelopeRefusal::Mismatch => RepoError::Mismatch,
                _ => RepoError::Store("open refused".into()),
            })
    }

    /// A seal over a NEW identity that is stored nowhere yet (the rotation of the identity, R5): the caller seals the identity by the way
    /// ([`ValueSeal::seal_identity`]) and writes it in the same transaction that moves the entry keys to it.
    pub(crate) fn generate() -> Self {
        Self::new(VaultIdentity::generate())
    }

    /// This identity sealed by `unsealer` (one prompt; it may block: run it off the runtime for a way that prompts).
    ///
    /// # Errors
    /// `Unseal` with the one refusal of the way.
    pub(crate) fn seal_identity(
        &self,
        unsealer: &dyn Unsealer,
        ask: &dyn Ask,
    ) -> Result<SealedIdentity, OpenError> {
        run_off_runtime(|| unsealer.seal(&self.identity, ask))
    }

    /// The seal of any registered store, for tests that open a file without the outer encryption (feature `testing`).
    ///
    /// # Errors
    /// [`OpenError`].
    #[cfg(any(test, feature = "testing"))]
    pub async fn of_store(
        store: &Store,
        unsealer: &dyn Unsealer,
        ask: &dyn Ask,
    ) -> Result<Self, OpenError> {
        Self::load_or_make(store, unsealer, ask).await
    }

    /// The identity of the file: the stored one, opened by `unsealer`, or a new one sealed by it when the file has none
    /// yet (only a fresh table is empty).
    ///
    /// # Errors
    /// `WayDiffers` when the file was sealed by another way; `Unseal` with the one refusal of the way; `Store`.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) async fn load_or_make(
        store: &Store,
        unsealer: &dyn Unsealer,
        ask: &dyn Ask,
    ) -> Result<Self, OpenError> {
        let bad = |e: &dyn fmt::Display| OpenError::Store(e.to_string());
        let rows = store
            .read()
            .await
            .query(
                "SELECT way, sealed FROM vault_identity WHERE slot = ?",
                vec![text(SLOT)],
            )
            .await
            .map_err(|e| bad(&e))?;
        if let Some(r) = rows.first() {
            if get_text(r, 0).map_err(|e| bad(&e))? != unsealer.key() {
                return Err(OpenError::WayDiffers);
            }
            let bytes = hex::decode(&get_text(r, 1).map_err(|e| bad(&e))?)
                .ok_or_else(|| OpenError::Store("damaged identity".into()))?;
            let identity =
                run_off_runtime(|| unsealer.unseal(&SealedIdentity::from_bytes(bytes), ask))?;
            return Ok(Self::new(identity));
        }
        let identity = VaultIdentity::generate();
        let sealed = run_off_runtime(|| unsealer.seal(&identity, ask))?;
        let c = store.begin().await.map_err(|e| bad(&e))?;
        let r = c
            .exec(
                "INSERT INTO vault_identity (slot, way, sealed) VALUES (?,?,?)",
                vec![
                    text(SLOT),
                    text(unsealer.key()),
                    text(&hex::encode(sealed.as_bytes())),
                ],
            )
            .await
            .map(|_| ());
        c.finish(r).await.map_err(|e| bad(&e))?;
        Ok(Self::new(identity))
    }

    /// The way and the SEALED identity stored in the file (what a proof of the password checks against), or `None` when the file has
    /// none yet. Never the opened identity.
    ///
    /// # Errors
    /// `Store` (no detail from the engine beyond its text).
    pub(crate) async fn stored(
        store: &Store,
    ) -> Result<Option<(String, SealedIdentity)>, OpenError> {
        let bad = |e: &dyn fmt::Display| OpenError::Store(e.to_string());
        let rows = store
            .read()
            .await
            .query(
                "SELECT way, sealed FROM vault_identity WHERE slot = ?",
                vec![text(SLOT)],
            )
            .await
            .map_err(|e| bad(&e))?;
        let Some(r) = rows.first() else {
            return Ok(None);
        };
        let way = get_text(r, 0).map_err(|e| bad(&e))?;
        let bytes = hex::decode(&get_text(r, 1).map_err(|e| bad(&e))?)
            .ok_or_else(|| OpenError::Store("damaged identity".into()))?;
        Ok(Some((way, SealedIdentity::from_bytes(bytes))))
    }

    /// Seal the same identity again under another way and replace the row: the values stay readable, only the way to
    /// open them changes.
    ///
    /// # Errors
    /// `Unseal` when the new way refuses; `Store`.
    pub(crate) async fn rewrap(
        &self,
        store: &Store,
        unsealer: &dyn Unsealer,
        ask: &dyn Ask,
    ) -> Result<(), OpenError> {
        let sealed = run_off_runtime(|| unsealer.seal(&self.identity, ask))?;
        self.replace_sealed(store, unsealer.key(), &sealed, &|| true)
            .await
            .map_err(SealStop::into_open)
    }

    /// Seal the identity under `unsealer` on a thread of its own and AWAIT the result (the way may prompt a person for minutes: the
    /// runtime must keep serving meanwhile). The thread owns what it needs; nothing here blocks the caller's thread.
    ///
    /// # Errors
    /// `Unseal` when the way refuses or the thread ends without an answer.
    pub(crate) async fn seal_off_thread(
        self: Arc<Self>,
        unsealer: Arc<dyn Unsealer>,
        ask: Arc<dyn Ask>,
        limit: std::time::Duration,
    ) -> Result<SealedIdentity, SealStop> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let timer_tx = tx.clone();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let timer_done = Arc::clone(&done);
        let deadline = std::time::Instant::now() + limit;
        // The deadline: a prompt that ignores its own timeout cannot hold the verb for ever (the thread is left behind, its answer dropped).
        let timer = std::thread::spawn(move || {
            loop {
                if timer_done.load(std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                std::thread::park_timeout(left);
            }
            let _ = timer_tx.send(Err(SealStop::Timeout));
        });
        std::thread::spawn(move || {
            let answer = unsealer
                .seal(&self.identity, ask.as_ref())
                .map_err(|e| SealStop::Failed(OpenError::Unseal(e)));
            let _ = tx.send(answer);
            done.store(true, std::sync::atomic::Ordering::SeqCst);
            timer.thread().unpark();
        });
        rx.recv()
            .await
            .unwrap_or(Err(SealStop::Failed(OpenError::Unseal(
                UnsealRefusal::Unavailable,
            ))))
    }

    /// Replace the stored sealed identity and its way in ONE transaction: a stop leaves the old row or the new one, never neither.
    ///
    /// # Errors
    /// `Store`.
    pub(crate) async fn replace_sealed(
        &self,
        store: &Store,
        way: &str,
        sealed: &SealedIdentity,
        open: &dyn Fn() -> bool,
    ) -> Result<(), SealStop> {
        let bad = |e: &dyn fmt::Display| SealStop::Failed(OpenError::Store(e.to_string()));
        let c = store.begin().await.map_err(|e| bad(&e))?;
        // INSIDE the transaction, right before the write: a lock that came during the prompt stops the change here.
        if !open() {
            let _ = c.finish(Ok(())).await; // nothing was written: an empty transaction ends
            return Err(SealStop::Locked);
        }
        let r = c
            .exec(
                "UPDATE vault_identity SET way = ?, sealed = ? WHERE slot = ?",
                vec![text(way), text(&hex::encode(sealed.as_bytes())), text(SLOT)],
            )
            .await
            .map(|_| ());
        c.finish(r).await.map_err(|e| bad(&e))
    }
}

/// A way may block (scrypt, a prompt, the OS keyring that calls `block_on`): run it on a plain scoped thread, which has
/// no runtime to panic on.
fn run_off_runtime<T: Send>(
    f: impl FnOnce() -> Result<T, UnsealRefusal> + Send,
) -> Result<T, OpenError> {
    std::thread::scope(|s| s.spawn(f).join())
        .unwrap_or_else(|_| Err(UnsealRefusal::Unavailable))
        .map_err(OpenError::Unseal)
}

/// Why sealing off the thread, or replacing the sealed identity, did not happen.
#[derive(Debug)]
pub(crate) enum SealStop {
    /// The prompt gave no answer within its time (the deadline, never the way's own refusal).
    Timeout,
    /// The vault was locked while the person was asked.
    Locked,
    /// The way or the file refused.
    Failed(OpenError),
}

impl SealStop {
    /// The open error this stop stands for where there is no better word (a timeout and a lock are the way's `Unavailable`).
    pub(crate) fn into_open(self) -> OpenError {
        match self {
            Self::Failed(e) => e,
            Self::Timeout | Self::Locked => OpenError::Unseal(UnsealRefusal::Unavailable),
        }
    }
}
