//! `Ask`: how the person is asked for a passphrase; the caller hands it in.
//!
//! Pattern: Capability with a Null Object – what is handed in is all this crate can use; no stdin, no environment,
//! no prompt in here. [`NoPerson`] is the object for "nobody stands at the door" (a bot seat, a run, a test).

use std::fmt;
use std::time::Duration;

use zeroize::Zeroizing;

/// What the passphrase is asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// A passphrase to protect the identity with (the person sets or confirms it).
    Seal,
    /// The passphrase that protects the identity (the person types it).
    Unseal,
}

/// A passphrase: wiped on drop, never printed, never empty (parse, don't validate).
pub struct Passphrase(Zeroizing<String>);

impl Passphrase {
    /// Takes the text over. `None` for an empty text: that is no passphrase.
    #[must_use]
    pub fn new(text: String) -> Option<Self> {
        if text.is_empty() {
            None
        } else {
            Some(Self(Zeroizing::new(text)))
        }
    }

    /// The text, for the one adapter that hands it to the KDF (never log it).
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase(<hidden>)")
    }
}

/// One sentence that says WHAT the person confirms (verb, entry, door): not empty, no control character (the prompt protocol is line
/// based). Parse, don't validate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmLine(String);

impl ConfirmLine {
    /// The sentence, or `None` when it is empty or holds a control character.
    #[must_use]
    pub fn new(text: impl Into<String>) -> Option<Self> {
        let text = text.into();
        (!text.is_empty() && !text.chars().any(char::is_control)).then_some(Self(text))
    }

    /// The sentence.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Pattern: Capability – the way to the person. `None` = the person is not there or declined.
pub trait Ask: Send + Sync {
    /// Asks the person for the passphrase.
    fn passphrase(&self, purpose: Purpose) -> Option<Passphrase>;

    /// Asks the person for the passphrase as the proof of presence for ONE action, and shows `what` so the person sees what they
    /// approve, and the question CLOSES by itself after `within` (an `Ask` that cannot close its question must not answer). The default is `None`:
    /// an `Ask` that cannot show the sentence or close the question gives no consent (fail closed).
    fn confirm(&self, what: &ConfirmLine, within: Duration) -> Option<Passphrase> {
        let _ = (what, within);
        None
    }
}

/// Pattern: Null Object – nobody is asked; every answer is `None`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPerson;

impl Ask for NoPerson {
    fn passphrase(&self, _purpose: Purpose) -> Option<Passphrase> {
        None
    }
}
