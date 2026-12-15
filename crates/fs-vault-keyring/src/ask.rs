//! `Ask`: how the person is asked for a passphrase; the caller hands it in.
//!
//! Pattern: Capability with a Null Object – what is handed in is all this crate can use; no stdin, no environment,
//! no prompt in here. [`NoPerson`] is the object for "nobody stands at the door" (a bot seat, a run, a test).

use std::fmt;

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

    /// The age form, a wiping copy that lives as long as the age object.
    pub(crate) fn to_age(&self) -> age::secrecy::SecretString {
        age::secrecy::SecretString::from(self.0.as_str())
    }
}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase(<hidden>)")
    }
}

/// Pattern: Capability – the way to the person. `None` = the person is not there or declined.
pub trait Ask: Send + Sync {
    /// Asks the person for the passphrase.
    fn passphrase(&self, purpose: Purpose) -> Option<Passphrase>;
}

/// Pattern: Null Object – nobody is asked; every answer is `None`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPerson;

impl Ask for NoPerson {
    fn passphrase(&self, _purpose: Purpose) -> Option<Passphrase> {
        None
    }
}
