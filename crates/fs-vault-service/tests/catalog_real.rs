//! The real reader in the service path: `ReaderLook` over `StandardCatalogReader` and a source of installed catalogs.
//! Pattern: Test double (`FakeSource`) under the real reader; flawed readers are the mutants.

use fs_contract_types::CheckedName;
use fs_kernel_interfaces::vault::{
    AccessKind, AccessKinds, CatalogProblem, CatalogReader, EntryKind, StandardCatalogReader,
    VaultSettings,
};
use fs_vault_service::fakes::FakeSource;
use fs_vault_service::{CatalogLook, NoCatalogs, ReaderLook};
use serde_json::{Value, json};

fn kinds() -> AccessKinds {
    AccessKinds::standard(VaultSettings::standard())
}
fn runner(package: &str) -> AccessKind {
    kinds().parse_spec("runner", package, "").unwrap()
}
fn field(package: &str, part: &str) -> AccessKind {
    kinds().parse_spec("person-field", package, part).unwrap()
}
fn catalog(module: &str, runs_with: &Value) -> Value {
    json!({ "module": module, "vault": { "runs_with": runs_with } })
}
fn source() -> FakeSource {
    FakeSource::default()
        .with_catalog(
            "fs-module-broadcast",
            catalog("fs-module-broadcast", &json!(["stream-key"])),
        )
        .with_catalog(
            "fs-module-bad",
            catalog("fs-module-bad", &json!("stream-key")),
        )
        .with_catalog("fs-broadcast", json!({ "module": "fs-broadcast" }))
        .with_field("fs-broadcast", "stream-key")
}
fn look() -> ReaderLook<FakeSource> {
    ReaderLook::standard(source(), VaultSettings::standard())
}

#[test]
fn a_runner_gets_the_runs_with_of_its_own_catalog() {
    let declared = look().declared(&runner("fs-module-broadcast")).unwrap();
    let want = vec![EntryKind::parse("stream-key").unwrap()];
    assert_eq!(declared.into_kinds(), want);
}

#[test]
fn a_package_that_is_not_installed_declares_nothing() {
    assert!(look().declared(&runner("fs-module-unknown")).is_none());
    assert!(
        look()
            .declared(&field("fs-unknown", "stream-key"))
            .is_none()
    );
}

#[test]
fn a_catalog_the_reader_refuses_declares_nothing() {
    assert!(look().declared(&runner("fs-module-bad")).is_none());
}

#[test]
fn a_person_field_must_be_declared_by_the_source() {
    assert!(
        look()
            .declared(&field("fs-broadcast", "stream-key"))
            .is_some()
    );
    assert!(
        look()
            .declared(&field("fs-broadcast", "other-key"))
            .is_none()
    );
}

fn foreign_runner_refused<R: CatalogReader>(reader: R) -> bool {
    let foreign = FakeSource::default().with_catalog(
        "fs-module-broadcast",
        catalog("fs-module-other", &json!(["stream-key"])),
    );
    let look = ReaderLook::with_reader(foreign, reader);
    look.declared(&runner("fs-module-broadcast")).is_none()
}

#[test]
fn a_foreign_catalog_cannot_make_a_runner() {
    assert!(foreign_runner_refused(StandardCatalogReader::new(
        VaultSettings::standard()
    )));
}

#[test]
fn without_catalogs_nothing_is_declared() {
    let look = ReaderLook::standard(NoCatalogs, VaultSettings::standard());
    assert!(look.declared(&runner("fs-module-broadcast")).is_none());
    assert!(
        look.declared(&field("fs-broadcast", "stream-key"))
            .is_none()
    );
}

/// Mutant: a reader that believes every spec (fails open).
struct Believer;
impl CatalogReader for Believer {
    fn runs_with(&self, _: &Value) -> Result<Vec<EntryKind>, CatalogProblem> {
        Ok(Vec::new())
    }
    fn try_access(
        &self,
        _: &Value,
        kind: &str,
        package: &str,
        part: &str,
    ) -> Result<AccessKind, CatalogProblem> {
        kinds()
            .parse_spec(kind, package, part)
            .map_err(|_| CatalogProblem::SpecRefused)
    }
}

#[test]
fn mutant_a_reader_that_believes_the_spec_is_caught() {
    assert!(
        !foreign_runner_refused(Believer),
        "the believer must fail the foreign-runner row"
    );
}
