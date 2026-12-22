//! The kinds data: the shipped file is well formed and the floors hold whatever a text says.

use fs_vault::meta::Kind;
use fs_vault_service::entry_kinds::{KindsProblem, parse, standard};

fn kind(word: &str) -> Kind {
    Kind::new(word).expect("a kind")
}

#[test]
fn the_shipped_data_names_the_store_key() {
    let props = standard().props_of(&kind("store-key"));
    assert!(props.generated_only() && props.bound_door());
    assert_eq!(
        props.purpose().map(fs_vault::meta::Purpose::as_str),
        Some("store-key")
    );
}

#[test]
fn a_text_that_weakens_the_floor_is_held_to_it() {
    let rules =
        parse("[kinds.store-key]\ngenerated-only = false\nbound-door = false\n").expect("parsed");
    let props = rules.props_of(&kind("store-key"));
    assert!(props.generated_only() && props.bound_door() && props.purpose().is_some());
}

#[test]
fn another_kind_can_be_made_stricter_by_data() {
    let rules = parse("[kinds.token]\ngenerated-only = true\n").expect("parsed");
    assert!(rules.props_of(&kind("token")).generated_only());
    assert!(rules.props_of(&kind("password")).is_plain());
}

#[test]
fn a_bad_text_is_refused_with_a_word() {
    assert_eq!(parse("not toml [").unwrap_err(), KindsProblem::NotToml);
    assert_eq!(
        parse("[kinds.Bad_Kind]\n").unwrap_err(),
        KindsProblem::Shape
    );
    assert_eq!(
        parse("[kinds.token]\ngenerated-only = \"yes\"\n").unwrap_err(),
        KindsProblem::Shape
    );
    assert_eq!(
        parse("[kinds.token]\npurpose = \"has spaces\"\n").unwrap_err(),
        KindsProblem::Shape
    );
}
