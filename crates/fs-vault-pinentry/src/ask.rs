//! The `Ask` over pinentry.
//!
//! Pattern: Adapter – see the crate doc.

use std::time::Duration;

use fs_vault_envelope::{Ask, ConfirmLine, Passphrase, Purpose};
use pinentry::PassphraseInput;
use secrecy::ExposeSecret;

use crate::path::PinentryPath;
use crate::texts::PromptTexts;

/// Pattern: Adapter – asks the person through pinentry. `None` when the person cancels, types nothing, or no prompt can be started.
#[derive(Clone, Debug)]
pub struct PinentryAsk {
    program: PinentryPath,
    texts: PromptTexts,
    /// How long a password prompt stays open before it closes itself; none = the program's own default.
    wait: Option<Duration>,
}

impl PinentryAsk {
    /// Asks through the program at `program`, with the words of `texts` (resolved by the caller in the person's language).
    #[must_use]
    pub fn new(program: PinentryPath, texts: PromptTexts) -> Self {
        Self {
            program,
            texts,
            wait: None,
        }
    }

    /// The same prompt, but every password prompt (also setting a new one) closes itself after `wait`: no question stays on the screen
    /// for ever and none holds a thread for ever.
    #[must_use]
    pub fn with_wait(mut self, wait: Duration) -> Self {
        self.wait = Some(wait);
        self
    }
}

impl Ask for PinentryAsk {
    fn passphrase(&self, purpose: Purpose) -> Option<Passphrase> {
        let t = &self.texts;
        let (prompt, description) = match purpose {
            Purpose::Seal => (&t.seal_prompt, &t.seal_description),
            Purpose::Unseal => (&t.unseal_prompt, &t.unseal_description),
        };
        let mut input = PassphraseInput::with_binary(self.program.as_path())?;
        input
            .with_description(description.as_str())
            .with_prompt(prompt.as_str());
        if let Some(wait) = self.wait {
            input.with_timeout(u16::try_from(wait.as_secs().max(1)).unwrap_or(u16::MAX));
        }
        if purpose == Purpose::Seal {
            input.with_confirmation(t.seal_repeat.as_str(), t.seal_mismatch.as_str());
        }
        let typed = input.interact().ok()?;
        Passphrase::new(typed.expose_secret().to_string())
    }

    fn confirm(&self, what: &ConfirmLine, within: Duration) -> Option<Passphrase> {
        let mut input = PassphraseInput::with_binary(self.program.as_path())?;
        // The prompt closes itself (SETTIMEOUT, whole seconds, at least one): a refused question is never left on the screen.
        let seconds = u16::try_from(within.as_secs().max(1)).unwrap_or(u16::MAX);
        input
            .with_description(what.as_str())
            .with_prompt(self.texts.confirm_prompt.as_str())
            .with_timeout(seconds);
        let typed = input.interact().ok()?;
        Passphrase::new(typed.expose_secret().to_string())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_missing_program_is_no_passphrase_never_a_panic() {
        let ask = PinentryAsk::new(
            PinentryPath::new("/nonexistent/pinentry").unwrap(),
            crate::texts::test_texts(),
        );
        assert!(ask.passphrase(Purpose::Unseal).is_none());
    }
}
