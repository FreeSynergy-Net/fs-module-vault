//! `Recipient` and `VaultIdentity`: the public and the private half of the vault's own age key.
//!
//! Pattern: Adapter – thin wrappers over the age post-quantum (pq) key objects; no key logic of our own.

use std::fmt;
use std::str::FromStr;

use age::secrecy::ExposeSecret;
use fs_kernel_types::Secret;

/// Who a value is sealed to (the public half). Not secret.
#[derive(Clone, Debug)]
pub struct Recipient(pub(crate) age::pq::Recipient);

impl Recipient {
    /// Parse the text form (`age1...`); the one place a recipient comes from text.
    ///
    /// # Errors
    /// Returns `None` when the text is not an age recipient (no detail).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        age::pq::Recipient::from_str(text).ok().map(Self)
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// The private half of the vault's own age key. Wiped by age on drop; never printed.
pub struct VaultIdentity(pub(crate) age::pq::Identity);

impl VaultIdentity {
    /// A new random identity (OS randomness, through age).
    #[must_use]
    pub fn generate() -> Self {
        Self(age::pq::Identity::generate())
    }

    /// Parse the secret text form (`AGE-SECRET-KEY-1...`), e.g. read from the key source.
    #[must_use]
    pub fn parse(text: &Secret<String>) -> Option<Self> {
        age::pq::Identity::from_str(text.expose_secret())
            .ok()
            .map(Self)
    }

    /// The text form, to hand to the key source; it lives in a wiping type.
    #[must_use]
    pub fn to_secret_text(&self) -> Secret<String> {
        Secret::new(self.0.to_string().expose_secret().to_owned())
    }

    /// The public half.
    #[must_use]
    pub fn to_recipient(&self) -> Recipient {
        Recipient(self.0.to_public())
    }
}

impl fmt::Debug for VaultIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultIdentity(<hidden>)")
    }
}
