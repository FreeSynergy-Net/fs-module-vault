//! `RuledAsk`: the person's `Ask` held to the new-password rule when the FIRST vault password is made (review M3.1).
//!
//! Pattern: Decorator – every `Seal` answer shorter than the rule is `None` (no password), so nothing is sealed and no
//! identity row is written; `Unseal` (the person types the existing password) passes through unchanged. `change_way`
//! has its own check (`CheckedNew`); this is the same rule at the other place a password is made.

use fs_vault_envelope::{Ask, ConfirmLine, Passphrase, Purpose};
use std::time::Duration;

use crate::NewPasswordRule;

/// The person's way, with the rule for a new password.
pub struct RuledAsk<'a> {
    inner: &'a dyn Ask,
    rule: NewPasswordRule,
}

impl<'a> RuledAsk<'a> {
    /// `inner` held to `rule` (which is itself held to the floor in code).
    #[must_use]
    pub const fn new(inner: &'a dyn Ask, rule: NewPasswordRule) -> Self {
        Self { inner, rule }
    }
}

impl Ask for RuledAsk<'_> {
    fn passphrase(&self, purpose: Purpose) -> Option<Passphrase> {
        let answer = self.inner.passphrase(purpose)?;
        if purpose == Purpose::Seal && answer.expose().chars().count() < self.rule.min() {
            return None;
        }
        Some(answer)
    }

    fn confirm(&self, what: &ConfirmLine, within: Duration) -> Option<Passphrase> {
        self.inner.confirm(what, within)
    }
}
