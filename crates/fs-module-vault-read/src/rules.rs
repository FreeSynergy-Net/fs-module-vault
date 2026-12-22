//! The rules of the read side: nothing is allowed through the generic door and nothing is shown.
//!
//! Pattern: Null Object (a rule set that grants nothing) - fail closed. The vault's own rights stay in its door (the presence proof,
//! the access kinds); this module takes none of them over and so can widen none of them.

use fs_kernel_decision::{Decide, Ruling};
use fs_kernel_interfaces::module::{
    Allowed, Ask, Context, Denied, HiddenReason, RightsRules, Seen, Verdict,
};

/// The code of the one refusal.
const NO_COMMANDS: Denied = Denied::fixed("vault-no-module-commands");

/// The rules that allow no command and show no field and no record.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoCommands;

impl Decide<Ask<'_>> for NoCommands {
    type Yes = Allowed;
    type No = Denied;

    fn decide(&self, _: &Ask<'_>) -> Verdict {
        Ruling::No(NO_COMMANDS)
    }
}

impl RightsRules for NoCommands {
    fn hidden(&self, _: &Context, _: &str, _: &str) -> Option<HiddenReason> {
        Some(HiddenReason::Sensitive)
    }

    fn sees(&self, _: &Context, _: &str) -> Seen {
        Seen::Hidden
    }
}
