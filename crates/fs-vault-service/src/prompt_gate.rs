//! The ONE place for a prompt: whoever asks the person takes it first, a second question is refused, never queued.
//!
//! Pattern: Guard - a numbered slot (mutual exclusion that fails closed) plus [`GatedAsk`], a Decorator over an `Ask` that takes the
//! slot before it asks.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fs_vault_envelope::{Ask, ConfirmLine, Passphrase, Purpose};

/// The number of the prompt that is open (0 = none). Whoever ends a prompt releases only ITS number, so a late thread of an old prompt
/// can never free the place of a newer one.
#[derive(Debug)]
pub struct OpenPrompt {
    slot: AtomicU64,
    /// Numbers for prompts that have no challenge: counted down from the top, so they never meet a challenge number.
    gated: AtomicU64,
}

impl Default for OpenPrompt {
    fn default() -> Self {
        Self {
            slot: AtomicU64::new(0),
            gated: AtomicU64::new(u64::MAX),
        }
    }
}

impl OpenPrompt {
    /// Take the place for prompt `number` (>= 1); false when another prompt is open.
    pub(crate) fn take(&self, number: u64) -> bool {
        self.slot
            .compare_exchange(0, number, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// Free the place if it is still held by prompt `number`.
    pub(crate) fn release(&self, number: u64) {
        let _ = self
            .slot
            .compare_exchange(number, 0, Ordering::SeqCst, Ordering::SeqCst);
    }

    /// Take the place for a prompt with no challenge number; the place is freed when the guard drops.
    fn take_numbered(self: &Arc<Self>) -> Option<Release> {
        let number = self.gated.fetch_sub(1, Ordering::SeqCst);
        self.take(number).then(|| Release {
            open: Arc::clone(self),
            number,
        })
    }
}

/// Frees the place of its prompt when the prompt thread ends, also when it panics (management does not stay dead until a restart).
pub(crate) struct Release {
    pub(crate) open: Arc<OpenPrompt>,
    pub(crate) number: u64,
}

impl Drop for Release {
    fn drop(&mut self) {
        self.open.release(self.number);
    }
}

/// Pattern: Decorator - an `Ask` that takes the one prompt place first; while another prompt is open it asks nobody (fail closed).
pub struct GatedAsk {
    inner: Arc<dyn Ask>,
    gate: Arc<OpenPrompt>,
    /// The number of the prompt this ask last opened (0 = none), so the end of the verb can free its place.
    held: AtomicU64,
}

impl GatedAsk {
    /// `inner` asks only while it holds the place of `gate`.
    #[must_use]
    pub(crate) fn new(inner: Arc<dyn Ask>, gate: Arc<OpenPrompt>) -> Self {
        Self {
            inner,
            gate,
            held: AtomicU64::new(0),
        }
    }

    /// Free the place of the prompt this ask opened last, even when its thread is still stuck (the verb ended or ran out of time). A
    /// late end of that thread frees only its own number, so it never frees the place of a newer prompt.
    pub(crate) fn free(&self) {
        self.gate.release(self.held.swap(0, Ordering::SeqCst));
    }
}

impl Ask for GatedAsk {
    fn passphrase(&self, purpose: Purpose) -> Option<Passphrase> {
        let place = self.gate.take_numbered()?;
        self.held.store(place.number, Ordering::SeqCst);
        self.inner.passphrase(purpose)
    }

    fn confirm(&self, what: &ConfirmLine, within: std::time::Duration) -> Option<Passphrase> {
        let place = self.gate.take_numbered()?;
        self.held.store(place.number, Ordering::SeqCst);
        self.inner.confirm(what, within)
    }
}

/// Pattern: Decorator - a `WayChanger` that frees the prompt place of its ask when the change ends or runs out of time, so a prompt that
/// ignores its own timeout cannot hold the place (the consent prompt has the same by its grace timer).
pub struct GatedChange {
    inner: Arc<dyn fs_vault::WayChanger>,
    ask: Arc<GatedAsk>,
}

impl GatedChange {
    /// `inner` changes the way, asking through `ask`.
    #[must_use]
    pub(crate) fn new(inner: Arc<dyn fs_vault::WayChanger>, ask: Arc<GatedAsk>) -> Self {
        Self { inner, ask }
    }
}

#[async_trait::async_trait(?Send)]
impl fs_vault::WayChanger for GatedChange {
    async fn change(&self, open: &dyn Fn() -> bool) -> Result<(), fs_vault::ChangeRefusal> {
        let done = self.inner.change(open).await;
        self.ask.free();
        done
    }

    async fn change_locking(
        &self,
        core: &dyn fs_vault::CoreSwitch,
    ) -> Result<(), fs_vault::ChangeRefusal> {
        let done = self.inner.change_locking(core).await;
        self.ask.free();
        done
    }

    async fn ask_new(
        &self,
    ) -> Result<Option<Box<dyn fs_vault::AskedWay + '_>>, fs_vault::ChangeRefusal> {
        // The prompt place is freed as soon as the question ended, so the next prompt (a consent) can stand after it.
        let done = self.inner.ask_new().await;
        self.ask.free();
        done
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// Asks the other gated ask from INSIDE its own prompt, and notes whether it was refused.
    struct Inside(Arc<Mutex<Option<Arc<GatedAsk>>>>, Arc<Mutex<Vec<bool>>>);

    impl Ask for Inside {
        fn passphrase(&self, purpose: Purpose) -> Option<Passphrase> {
            // While this prompt is open, a second gated ask must be refused.
            let other = self.0.lock().unwrap().clone().unwrap();
            self.1
                .lock()
                .unwrap()
                .push(other.passphrase(purpose).is_none());
            Passphrase::new("x".into())
        }
    }

    #[test]
    fn a_second_prompt_is_refused_while_one_is_open_and_allowed_after() {
        let gate = Arc::new(OpenPrompt::default());
        let slot = Arc::new(Mutex::new(None));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let ask = Arc::new(GatedAsk::new(
            Arc::new(Inside(slot.clone(), seen.clone())),
            gate.clone(),
        ));
        *slot.lock().unwrap() = Some(ask.clone());
        assert!(ask.passphrase(Purpose::Seal).is_some());
        assert_eq!(*seen.lock().unwrap(), vec![true], "refused while open");
        // The place is free again afterwards; a consent prompt can take it too.
        assert!(gate.take(7));
        assert!(
            ask.passphrase(Purpose::Seal).is_none(),
            "refused while a consent prompt is open"
        );
        gate.release(7);
        assert!(ask.passphrase(Purpose::Seal).is_some());
    }
}
