//! The vault as a reading module.
//!
//! Pattern: Strategy (`ModuleRead`) + Null Object (nothing to read: every read refuses with a code).

use fs_kernel_interfaces::module::{
    Blob, ChangeFeed, ChangePage, ChangesQuery, Context, Declaration, ModuleRead, Page, PageQuery,
    Refusal, RightsRules,
};

use crate::declared::{Unspecified, declaration};
use crate::rules::NoCommands;

/// The level of the form source this module speaks (the number the contract's own fake uses).
const LEVEL: u32 = 2;

/// The `AppStream` id of the vault as provider.
const PROVIDER: &str = "net.freesynergy.Vault";

/// The code every refused read carries.
const SHOWS_NOTHING: &str = "vault-shows-nothing";

/// The vault, seen from the module contract: its declaration, and no records.
#[derive(Debug)]
pub struct VaultModule {
    declared: Declaration,
    rules: NoCommands,
}

impl VaultModule {
    /// The module, with its declaration made from the actions of the service.
    ///
    /// # Errors
    /// The declaration cannot be made ([`Unspecified`]): no module is better than one that declares less than it enforces.
    pub fn new() -> Result<Self, Unspecified> {
        Ok(Self {
            declared: declaration()?,
            rules: NoCommands,
        })
    }
}

// The trait is async and the vault has nothing to await: it answers at once.
#[allow(clippy::unused_async_trait_impl)]
impl ModuleRead for VaultModule {
    fn level(&self) -> u32 {
        LEVEL
    }

    fn provider(&self) -> &str {
        PROVIDER
    }

    fn rules(&self) -> &dyn RightsRules {
        &self.rules
    }

    fn declared(&self) -> &Declaration {
        &self.declared
    }

    async fn page(&self, _: &Context, _: PageQuery) -> Result<Page, Refusal> {
        Err(Refusal::forbidden(SHOWS_NOTHING))
    }

    async fn blob(&self, _: &Context, _: &str, _: &str) -> Result<Blob, Refusal> {
        Err(Refusal::forbidden(SHOWS_NOTHING))
    }

    async fn changes(&self, _: &Context, _: ChangesQuery) -> Result<ChangePage, Refusal> {
        Err(Refusal::forbidden(SHOWS_NOTHING))
    }

    fn feed(&self, _: ChangeFeed) {}
}
