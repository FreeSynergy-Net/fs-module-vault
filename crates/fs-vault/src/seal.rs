//! The vault's own seal: the age identity and the envelope that seals and opens one value.
//!
//! Pattern: Adapter – `ValueSeal` puts the `ValueEnvelope` (age v1, `fs-vault-envelope`) behind the repository; the
//! repository tells it "seal this under this binding" and gets a yes or a refusal, it never looks inside.
//!
//! Home of the identity: `vault.key` holds it ONLY sealed by the active `Unsealer` (passphrase: age scrypt; keyring: the
//! key store object), never in the clear, so the ciphertext and the thing that opens it are not both in `vault.db` (M3a). The way and the person come in from outside: no stdin, environment or prompt in here.

use std::fmt;
use std::sync::Arc;

use fs_vault_envelope::{
    AgeEnvelope, Ask, Recipient, SealedIdentity, UnsealRefusal, Unsealer, VaultIdentity,
};

use crate::open::OpenError;

mod entry;
mod record;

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

    /// A seal over a NEW identity that is stored nowhere yet (the rotation of the identity, R5): the caller seals the identity by the way
    /// ([`ValueSeal::seal_identity`]) and writes it in the same transaction that moves the entry keys to it.
    pub(crate) fn generate() -> Self {
        Self::new(VaultIdentity::generate())
    }

    /// The MAC key of one table of the vault file (H3b), derived from this identity.
    ///
    /// # Errors
    /// `Store` ("damaged row", no detail) when the derivation cannot run.
    pub(crate) fn row_key(
        &self,
        table: &str,
    ) -> Result<fs_vault_envelope::RowMacKey, crate::repository::RepoError> {
        fs_vault_envelope::RowMacKey::derive(&self.identity, table)
            .map_err(|_| crate::repository::RepoError::Store("damaged row".into()))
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

/// Why sealing off the thread did not happen.
#[derive(Debug)]
pub(crate) enum SealStop {
    /// The prompt gave no answer within its time (the deadline, never the way's own refusal).
    Timeout,
    /// The way or the file refused.
    Failed(OpenError),
}
