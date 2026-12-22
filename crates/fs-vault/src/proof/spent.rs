//! [`Spent`]: the proof as the verb takes it: spent once, bound to what the person confirmed.
//!
//! Pattern: Capability (private constructor) - only the ledger makes one; a verb checks that it is for exactly this action.

use fs_kernel_types::SecretId;

use super::challenge::Verb;
use crate::door::AccessName;
use crate::meta::Kind;
use crate::refusal::Refusal;

/// A proof that counted and is used up: the capability of ONE action (this verb on this entry for this door). Its fields are private and
/// only [`Ledger::consume`] makes one, so no code can make a proof up; the vault's own verbs take it by value, so it is spent by the
/// action it was given for and cannot be used twice.
///
/// ```compile_fail
/// use fs_vault::{AccessName, Spent, Verb};
/// fn forge(entry: Option<fs_kernel_types::SecretId>, door: AccessName) -> Spent {
///     Spent { verb: Verb::Allow, entry, door }
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Spent {
    pub(super) verb: Verb,
    pub(super) entry: Option<SecretId>,
    pub(super) kind: Option<Kind>,
    pub(super) door: AccessName,
}

impl Spent {
    /// Whether this proof was given for exactly `verb` on `entry` for `door`.
    ///
    /// # Errors
    /// `NotYet`: the person has not proved presence for this action.
    pub(crate) fn check(
        &self,
        verb: Verb,
        entry: Option<SecretId>,
        door: Option<&AccessName>,
    ) -> Result<(), Refusal> {
        if self.verb == verb && self.entry == entry && door == Some(&self.door) {
            Ok(())
        } else {
            Err(Refusal::NotYet)
        }
    }

    /// A proof for tests of the core (never in a service build).
    /// Whether this proof was given for a new entry of exactly `kind` (the proof of a `generate` is bound to the kind).
    pub(crate) fn check_kind(&self, kind: &Kind) -> Result<(), Refusal> {
        if self.kind.as_ref() == Some(kind) {
            Ok(())
        } else {
            Err(Refusal::NotYet)
        }
    }

    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn for_tests(verb: Verb, entry: Option<SecretId>, door: AccessName) -> Self {
        Self {
            verb,
            entry,
            kind: None,
            door,
        }
    }

    /// A proof for a new entry of `kind` (the verb `generate`). Only for tests.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn for_tests_kind(verb: Verb, kind: Kind, door: AccessName) -> Self {
        Self {
            verb,
            entry: None,
            kind: Some(kind),
            door,
        }
    }
}
