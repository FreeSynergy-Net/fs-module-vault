//! Conformance kit of `Unsealer`: every implementation runs [`run_unsealer_conformance`].
//!
//! Pattern: Template Method – one fixed list of rules, run against any unsealer object; the rules that need a
//! person follow from `proves()` (data of the object), never from its name.

use fs_vault_envelope::VaultIdentity;
use fs_vault_envelope::{Ask, NoPerson, Passphrase, Purpose};
use fs_vault_envelope::{Proof, SealedIdentity, UnsealRefusal, Unsealer};

const RIGHT: &str = "correct horse battery staple";
const WRONG: &str = "incorrect horse battery staple";

/// An `Ask` that always answers with one passphrase (tests and the kit; a real caller asks a person).
#[derive(Clone, Debug)]
pub struct ScriptedAsk(String);

impl ScriptedAsk {
    /// Answers `text` every time.
    #[must_use]
    pub fn new(text: &str) -> Self {
        Self(text.to_owned())
    }
}

impl Ask for ScriptedAsk {
    fn passphrase(&self, _purpose: Purpose) -> Option<Passphrase> {
        Passphrase::new(self.0.clone())
    }

    fn confirm(
        &self,
        _what: &fs_vault_envelope::ConfirmLine,
        _within: std::time::Duration,
    ) -> Option<Passphrase> {
        Passphrase::new(self.0.clone())
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Run every rule against `way`; panics with the name of the first one that fails.
///
/// Rules: a way that proves something refuses to seal and to open without the person (`NoPerson`); a round trip
/// gives the same identity; a wrong passphrase, a damaged byte and empty bytes are ONE refusal (no detail); a way
/// that proves nothing opens without the person; the secret text of the identity is not in the sealed bytes;
/// `Debug` of the sealed form and of a passphrase shows nothing.
///
/// The way must be fresh: it may hold no identity yet (the keyring way refuses to overwrite).
///
/// # Panics
/// On the first rule that does not hold.
pub fn run_unsealer_conformance(way: &dyn Unsealer) {
    let identity = VaultIdentity::generate();
    let right = ScriptedAsk::new(RIGHT);
    let wrong = ScriptedAsk::new(WRONG);
    let needs_person = way.proves() > Proof::Nothing;

    if needs_person {
        assert_eq!(
            way.seal(&identity, &NoPerson).err(),
            Some(UnsealRefusal::NoPerson),
            "seal without the person"
        );
    }
    let sealed = way.seal(&identity, &right).expect("seal");

    let back = way.unseal(&sealed, &right).expect("round trip");
    assert_eq!(
        back.to_recipient().to_string(),
        identity.to_recipient().to_string(),
        "round trip gives the same identity"
    );

    let text = identity.to_secret_text();
    assert!(
        !find(sealed.as_bytes(), text.expose_secret().as_bytes())
            && !find(sealed.as_bytes(), b"AGE-SECRET-KEY"),
        "the identity is readable in the sealed bytes"
    );
    if needs_person {
        assert_eq!(
            way.unseal(&sealed, &NoPerson).err(),
            Some(UnsealRefusal::NoPerson),
            "open without the person"
        );
        let refused = way.unseal(&sealed, &wrong).err();
        assert_eq!(refused, Some(UnsealRefusal::Refused), "wrong passphrase");
        let mut damaged = sealed.as_bytes().to_vec();
        let last = damaged.len() - 1;
        damaged[last] ^= 0x01;
        assert_eq!(
            way.unseal(&SealedIdentity::from_bytes(damaged), &right)
                .err(),
            refused,
            "damaged byte gives the same refusal as a wrong passphrase"
        );
        assert_eq!(
            way.unseal(&SealedIdentity::from_bytes(Vec::new()), &right)
                .err(),
            refused,
            "empty bytes give the same refusal"
        );
    } else {
        assert!(
            way.unseal(&sealed, &NoPerson).is_ok(),
            "a way that proves nothing opens without the person"
        );
    }

    assert!(
        !format!("{sealed:?}").contains("AGE-SECRET-KEY"),
        "Debug of the sealed form shows the key"
    );
    let pass = Passphrase::new(RIGHT.to_owned()).expect("passphrase");
    assert!(
        !format!("{pass:?}").contains("correct"),
        "Debug of a passphrase shows it"
    );
}
