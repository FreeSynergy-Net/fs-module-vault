//! What the installed packages declare: the tree of the read form `declared@1.0.0` read into facts. No row = not declared.
//!
//! Pattern: Table test over `Facts::from_rows` with rows shaped as the catalog module makes them (ids `<root>#<n>`).

use fs_vault_service::{FactRow, Facts, Part};

fn row(id: &str, parent: Option<&str>, part: Part, name: &str, basic: Option<&str>) -> FactRow {
    FactRow {
        id: id.to_owned(),
        parent: parent.map(str::to_owned),
        part,
        name: name.to_owned(),
        basic: basic.map(str::to_owned),
    }
}

/// package `fs-mail`: kind `Login` with a secret `password` and a text `user`; it uses the kinds `Login` and `Token` of `vault`.
fn mail() -> Vec<FactRow> {
    vec![
        row("declared:app/fs-mail", None, Part::Package, "fs-mail", None),
        row(
            "declared:app/fs-mail#1",
            Some("declared:app/fs-mail"),
            Part::Kind,
            "Login",
            None,
        ),
        row(
            "declared:app/fs-mail#1#1",
            Some("declared:app/fs-mail#1"),
            Part::Field,
            "password",
            Some("secret"),
        ),
        row(
            "declared:app/fs-mail#1#2",
            Some("declared:app/fs-mail#1"),
            Part::Field,
            "user",
            Some("text"),
        ),
        row(
            "declared:app/fs-mail#2",
            Some("declared:app/fs-mail"),
            Part::Uses,
            "vault",
            None,
        ),
        row(
            "declared:app/fs-mail#2#1",
            Some("declared:app/fs-mail#2"),
            Part::Kind,
            "Login",
            None,
        ),
        row(
            "declared:app/fs-mail#2#2",
            Some("declared:app/fs-mail#2"),
            Part::Kind,
            "Token",
            None,
        ),
    ]
}

#[test]
fn a_package_declares_its_secret_fields_and_the_kinds_it_uses_of_the_vault() {
    let facts = Facts::from_rows(&mail());
    assert!(facts.declares_secret_field("fs-mail", "password"));
    assert!(
        !facts.declares_secret_field("fs-mail", "user"),
        "a text field is no secret"
    );
    assert!(!facts.declares_secret_field("fs-mail", "nothing"));
    assert_eq!(facts.kinds_used("fs-mail", "vault"), vec!["Login", "Token"]);
    assert_eq!(facts.kinds_used("fs-mail", "other"), Vec::<String>::new());
}

#[test]
fn no_row_is_not_declared_never_no_secrets() {
    let facts = Facts::from_rows(&mail());
    assert!(!facts.declares_secret_field("fs-unknown", "password"));
    assert_eq!(
        facts.kinds_used("fs-unknown", "vault"),
        Vec::<String>::new()
    );
    assert!(Facts::from_rows(&[]).is_empty());
    assert!(Facts::none().is_empty());
}

#[test]
fn a_field_without_a_basic_word_and_an_orphan_row_grant_nothing() {
    let mut rows = mail();
    rows.push(row(
        "x#1",
        Some("missing-parent"),
        Part::Field,
        "stray",
        Some("secret"),
    ));
    rows.push(row(
        "declared:app/fs-mail#1#3",
        Some("declared:app/fs-mail#1"),
        Part::Field,
        "bare",
        None,
    ));
    let facts = Facts::from_rows(&rows);
    assert!(!facts.declares_secret_field("fs-mail", "stray"));
    assert!(!facts.declares_secret_field("fs-mail", "bare"));
}

#[test]
fn the_same_package_under_two_ids_is_collapsed_by_its_name() {
    let mut rows = mail();
    rows.push(row(
        "declared:fs-mail",
        None,
        Part::Package,
        "fs-mail",
        None,
    ));
    rows.push(row(
        "declared:fs-mail#1",
        Some("declared:fs-mail"),
        Part::Kind,
        "Login",
        None,
    ));
    rows.push(row(
        "declared:fs-mail#1#1",
        Some("declared:fs-mail#1"),
        Part::Field,
        "token",
        Some("secret"),
    ));
    let facts = Facts::from_rows(&rows);
    assert!(facts.declares_secret_field("fs-mail", "password"));
    assert!(
        facts.declares_secret_field("fs-mail", "token"),
        "both ids add up"
    );
    assert_eq!(facts.kinds_used("fs-mail", "vault"), vec!["Login", "Token"]);
}

#[test]
fn a_word_the_vault_does_not_know_is_no_part() {
    assert_eq!(Part::of_word("field"), Some(Part::Field));
    assert_eq!(Part::of_word("package"), Some(Part::Package));
    assert_eq!(Part::of_word("uses"), Some(Part::Uses));
    assert_eq!(Part::of_word("kind"), Some(Part::Kind));
    assert_eq!(Part::of_word("anything"), None);
}
