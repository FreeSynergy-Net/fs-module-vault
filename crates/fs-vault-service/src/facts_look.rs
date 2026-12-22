//! The vault's own look into what the installed packages declare.
//!
//! Pattern: Adapter (`CatalogLook` over [`Facts`]) - a person field is declared when its package declares a field of that name with the
//! basic word `secret`; a runner is declared when its package says which kinds of the vault it uses (`uses`). Nothing declared = the
//! introduction is refused, never guessed. The catalog states what a package CLAIMS; this look narrows, it never widens.

use fs_kernel_interfaces::vault::{AccessKind, EntryKind};
use fs_kernel_types::CheckedName;

use crate::catalog::{CatalogLook, Declared};
use crate::facts::Facts;

/// The name under which a package lists what it uses of THIS module (`uses` rows name the module).
const THIS_MODULE: &str = "vault";

/// Pattern: Adapter - the facts as a [`CatalogLook`].
#[derive(Clone, Debug)]
pub struct FactsLook {
    facts: Facts,
}

impl FactsLook {
    /// The look over `facts` (empty facts refuse everything).
    #[must_use]
    pub fn new(facts: Facts) -> Self {
        Self { facts }
    }
}

impl CatalogLook for FactsLook {
    fn declared(&self, access: &AccessKind) -> Option<Declared> {
        let package = access.package()?.as_str();
        if let Some(field) = access.part() {
            return self
                .facts
                .declares_secret_field(package, field.as_str())
                .then(|| Declared::runs_with(Vec::new()));
        }
        let kinds = self.facts.kinds_used(package, THIS_MODULE);
        if kinds.is_empty() {
            return None;
        }
        // One kind the vault cannot name makes the whole declaration unusable: it is refused, not narrowed to the rest.
        let parsed: Option<Vec<EntryKind>> =
            kinds.iter().map(|k| EntryKind::parse(k).ok()).collect();
        parsed.map(Declared::runs_with)
    }
}
