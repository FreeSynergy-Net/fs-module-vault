//! What the vault itself reads about an introduced access: does the package or part exist, which entry kinds does it run with.
//!
//! Pattern: Strategy (`CatalogLook`: the vault's OWN read of the installed, signature-checked catalog, VA-M5) + Value Object
//! (`Declared`) + Adapter (`ReaderLook`: the service's look is `StandardCatalogReader` of fs-kernel-interfaces 0.7.6 over the
//! catalog a small `CatalogSource` gives; NO second reader is written here). The spec TEXT never says what a module runs with.

use fs_contract_types::{CheckedName, ProviderName};
use fs_kernel_interfaces::vault::{
    AccessKind, CatalogReader, EntryKind, FieldName, StandardCatalogReader, VaultSettings,
};
use serde_json::Value;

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

/// Pattern: Strategy - where the INSTALLED, signature-checked catalogs are read from. The file source (which folder, which
/// signature check) is not decided here: the vault asks this small trait, a service build brings the real source, a test brings
/// [`crate::fakes::FakeSource`], and until a source exists [`NoCatalogs`] declares nothing, so nothing is granted (CHECKLIST).
pub trait CatalogSource {
    /// The installed catalog of `package` (the parsed `catalog/commands.json`), or `None` when it is not installed or cannot be read.
    fn catalog_of(&self, package: &ProviderName) -> Option<Value>;

    /// Whether the installed catalog of `package` declares the secret field `field`. A source that cannot tell says no (fail closed).
    fn declares_field(&self, package: &ProviderName, field: &FieldName) -> bool;
}

/// Pattern: Null Object - a source with no installed catalog: every introduction is refused.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoCatalogs;

impl CatalogSource for NoCatalogs {
    fn catalog_of(&self, _: &ProviderName) -> Option<Value> {
        None
    }

    fn declares_field(&self, _: &ProviderName, _: &FieldName) -> bool {
        false
    }
}

/// Pattern: Adapter - the vault's own look into the catalogs: the ONE reader of `vault.runs_with` (`StandardCatalogReader` of
/// fs-kernel-interfaces, through the trait [`CatalogReader`]) over the catalog the source gives. No second reader is written here;
/// this type only finds the catalog of the package, asks the reader, and checks that a person field is declared.
pub struct ReaderLook<S, R = StandardCatalogReader> {
    source: S,
    reader: R,
}

impl<S: CatalogSource> ReaderLook<S> {
    /// The look with the standard reader over the access kinds of `settings`.
    #[must_use]
    pub fn standard(source: S, settings: &VaultSettings) -> Self {
        Self::with_reader(source, StandardCatalogReader::new(settings))
    }
}

impl<S: CatalogSource, R: CatalogReader> ReaderLook<S, R> {
    /// The look with a reader of the caller's own (a kit mutant).
    #[must_use]
    pub fn with_reader(source: S, reader: R) -> Self {
        Self { source, reader }
    }
}

impl<S: CatalogSource, R: CatalogReader> CatalogLook for ReaderLook<S, R> {
    fn declared(&self, access: &AccessKind) -> Option<Declared> {
        let package = access.package()?;
        let catalog = self.source.catalog_of(package)?;
        let part = access.part().map_or("", |p| p.as_str());
        let resolved = self
            .reader
            .try_access(&catalog, access.key(), package.as_str(), part)
            .ok()?;
        if let Some(field) = resolved.part()
            && !self.source.declares_field(package, field)
        {
            return None;
        }
        Some(Declared::runs_with(resolved.runs_with().to_vec()))
    }
}
