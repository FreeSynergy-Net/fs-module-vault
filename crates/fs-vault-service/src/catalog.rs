//! What the vault itself reads about an introduced access: does the package or part exist, which entry kinds does it run with.
//!
//! Pattern: Strategy (`CatalogLook`: the vault's OWN read of the installed, signature-checked catalog, VA-M5) + Value Object
//! (`Declared`). The reader of the catalog is `StandardCatalogReader` of fs-kernel-interfaces 0.7.6, which the registry does not
//! serve yet: until it does this trait is the seam and NO second reader is written here (CHECKLIST). The spec TEXT never says
//! what a module runs with.

use fs_kernel_interfaces::vault::{AccessKind, EntryKind};

/// Pattern: Value Object - what the catalog declares for an access: the entry kinds it runs with (empty for a person field).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declared {
    runs_with: Vec<EntryKind>,
}

impl Declared {
    /// The declaration with `runs_with`.
    #[must_use]
    pub fn runs_with(runs_with: Vec<EntryKind>) -> Self {
        Self { runs_with }
    }

    /// The entry kinds, taken out to resolve an access.
    #[must_use]
    pub fn into_kinds(self) -> Vec<EntryKind> {
        self.runs_with
    }
}

/// Pattern: Strategy - the vault's own look into the installed catalog. `None` is "the catalog does not declare this package or
/// part" (or the catalog cannot be read): the introduction is refused, never guessed.
pub trait CatalogLook {
    /// What the catalog declares for `access`.
    fn declared(&self, access: &AccessKind) -> Option<Declared>;
}
