//! The `Ask` over pinentry.
//!
//! Pattern: Adapter – see the crate doc.

use fs_vault_envelope::{Ask, Passphrase, Purpose};
use pinentry::PassphraseInput;
use secrecy::ExposeSecret;

use crate::path::PinentryPath;

/// Pattern: Adapter – asks the person through pinentry. `None` when the person cancels, types nothing, or no prompt can be started.
#[derive(Clone, Debug)]
pub struct PinentryAsk {
    program: PinentryPath,
}

impl PinentryAsk {
    /// Asks through the program at `program`.
    #[must_use]
    pub fn new(program: PinentryPath) -> Self {
        Self { program }
    }
}

impl Ask for PinentryAsk {
    fn passphrase(&self, purpose: Purpose) -> Option<Passphrase> {
        let (prompt, description) = match purpose {
            Purpose::Seal => (
                "New vault password",
                "Choose the password that protects your vault.",
            ),
            Purpose::Unseal => (
                "Vault password",
                "Type your vault password to open the vault.",
            ),
        };
        let mut input = PassphraseInput::with_binary(self.program.as_path())?;
        input.with_description(description).with_prompt(prompt);
        if purpose == Purpose::Seal {
            input.with_confirmation("Repeat the password", "The two passwords differ.");
        }
        let typed = input.interact().ok()?;
        Passphrase::new(typed.expose_secret().to_string())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_missing_program_is_no_passphrase_never_a_panic() {
        let ask = PinentryAsk::new(PinentryPath::new("/nonexistent/pinentry").unwrap());
        assert!(ask.passphrase(Purpose::Unseal).is_none());
    }
}
