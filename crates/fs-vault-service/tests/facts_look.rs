//! The vault's own look over what the packages declare: a runner is known by the kinds its package uses of the vault, a person field
//! by a declared secret field; nothing declared is refused.
//!
//! Pattern: Table test over `FactsLook` with accesses parsed by the standard kinds.

use fs_kernel_interfaces::vault::{AccessKinds, VaultSettings};
use fs_vault_service::{CatalogLook, FactRow, Facts, FactsLook, Part};

fn row(id: &str, parent: Option<&str>, part: Part, name: &str, basic: Option<&str>) -> FactRow {
    FactRow {
        id: id.into(),
        parent: parent.map(str::to_owned),
        part,
        name: name.into(),
        basic: basic.map(str::to_owned),
    }
}

fn look() -> FactsLook {
    FactsLook::new(Facts::from_rows(&[
        row("p", None, Part::Package, "fs-module-broadcast", None),
        row("p#1", Some("p"), Part::Uses, "vault", None),
        row("p#1#1", Some("p#1"), Part::Kind, "stream-key", None),
        row("q", None, Part::Package, "fs-vaults", None),
        row("q#1", Some("q"), Part::Kind, "Form", None),
        row(
            "q#1#1",
            Some("q#1"),
            Part::Field,
            "vault-list",
            Some("secret"),
        ),
        row("q#1#2", Some("q#1"), Part::Field, "label", Some("text")),
    ]))
}

fn kinds() -> AccessKinds {
    AccessKinds::standard(VaultSettings::standard())
}

#[test]
fn a_runner_is_declared_by_the_kinds_its_package_uses_of_the_vault() {
    let access = kinds()
        .parse_spec("runner", "fs-module-broadcast", "")
        .expect("a runner");
    let declared = look().declared(&access).expect("declared");
    assert_eq!(declared.into_kinds().len(), 1);
}

#[test]
fn a_person_field_is_declared_only_when_it_is_a_secret_field() {
    let secret = kinds()
        .parse_spec("person-field", "fs-vaults", "vault-list")
        .expect("a field");
    assert!(look().declared(&secret).is_some());
    let text = kinds()
        .parse_spec("person-field", "fs-vaults", "label")
        .expect("a field");
    assert!(
        look().declared(&text).is_none(),
        "a text field is no secret field"
    );
}

#[test]
fn nothing_declared_is_refused_never_guessed() {
    let unknown = kinds()
        .parse_spec("runner", "fs-module-unknown", "")
        .expect("a runner");
    assert!(look().declared(&unknown).is_none());
    let nothing = FactsLook::new(Facts::none());
    let runner = kinds()
        .parse_spec("runner", "fs-module-broadcast", "")
        .expect("a runner");
    assert!(
        nothing.declared(&runner).is_none(),
        "no facts: no introduction"
    );
}
