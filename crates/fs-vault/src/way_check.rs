//! The person's `Ask` held to the new-password rule (shared by the password change and the rotation).
//!
//! Pattern: Decorator – the `Ask` of the person, checked before the new password is sealed.

use std::sync::{Arc, Mutex};

use fs_vault_envelope::{Ask, Passphrase, Purpose, SealedIdentity, Unsealer};

use crate::way_change::{ChangeRefusal, NewPasswordRule};

/// Pattern: Decorator - the person's `Ask` held to the new-password rule: what is asked is only the NEW password (`Purpose::Seal`).
/// It OWNS what it needs (`Arc`s, a copy of the stored seal) because the sealing runs on a thread of its own, off the runtime (M2).
pub(crate) struct CheckedNew {
    inner: Arc<dyn Ask>,
    rule: NewPasswordRule,
    unsealer: Arc<dyn Unsealer>,
    stored: SealedIdentity,
    refused: Arc<Mutex<Option<ChangeRefusal>>>,
}

/// Answers the one question of an unseal with a fixed password: "does this password already open the vault?". The password is held as a
/// [`Passphrase`] (wiped on drop), never as a plain `String` field (M3); each answer is a fresh wiped-on-drop copy.
struct Fixed(Passphrase);

impl Ask for Fixed {
    fn passphrase(&self, _: Purpose) -> Option<Passphrase> {
        Passphrase::new(self.0.expose().to_owned())
    }
}

impl CheckedNew {
    pub(crate) fn new(
        inner: Arc<dyn Ask>,
        rule: NewPasswordRule,
        unsealer: Arc<dyn Unsealer>,
        stored: SealedIdentity,
        refused: Arc<Mutex<Option<ChangeRefusal>>>,
    ) -> Self {
        Self {
            inner,
            rule,
            unsealer,
            stored,
            refused,
        }
    }

    fn refuse(&self, why: ChangeRefusal) -> Option<Passphrase> {
        if let Ok(mut slot) = self.refused.lock() {
            slot.get_or_insert(why);
        }
        None
    }
}

impl Ask for CheckedNew {
    fn passphrase(&self, purpose: Purpose) -> Option<Passphrase> {
        if purpose != Purpose::Seal {
            return None; // the old password was proved already; it is never asked here
        }
        let Some(new) = self.inner.passphrase(Purpose::Seal) else {
            return self.refuse(ChangeRefusal::NoNewPassword);
        };
        if new.expose().chars().count() < self.rule.min() {
            return self.refuse(ChangeRefusal::TooShort);
        }
        let probe = Fixed(Passphrase::new(new.expose().to_owned())?);
        if self.unsealer.unseal(&self.stored, &probe).is_ok() {
            return self.refuse(ChangeRefusal::SameAsOld);
        }
        Some(new)
    }
}
