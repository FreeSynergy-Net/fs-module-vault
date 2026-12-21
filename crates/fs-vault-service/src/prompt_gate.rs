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
}

impl GatedAsk {
    /// `inner` asks only while it holds the place of `gate`.
    #[must_use]
    pub(crate) fn new(inner: Arc<dyn Ask>, gate: Arc<OpenPrompt>) -> Self {
        Self { inner, gate }
    }
}

impl Ask for GatedAsk {
    fn passphrase(&self, purpose: Purpose) -> Option<Passphrase> {
        let _place = self.gate.take_numbered()?;
        self.inner.passphrase(purpose)
    }

    fn confirm(&self, what: &ConfirmLine, within: std::time::Duration) -> Option<Passphrase> {
        let _place = self.gate.take_numbered()?;
        self.inner.confirm(what, within)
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
