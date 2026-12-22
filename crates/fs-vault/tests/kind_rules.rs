//! What the table of kind properties promises: floors in code, an unlisted kind is plain, data only adds.

use std::collections::HashMap;

use fs_vault::kind_rules::{EntryKindRules, KindProps, STORE_KEY_KIND, STORE_KEY_PURPOSE};
use fs_vault::meta::{Kind, Purpose};

fn kind(word: &str) -> Kind {
    Kind::new(word).expect("a kind")
}

#[test]
fn the_store_key_kind_has_its_floor_with_no_data_at_all() {
    let props = EntryKindRules::default().props_of(&kind(STORE_KEY_KIND));
    assert!(props.generated_only() && props.bound_door());
    assert_eq!(
        props.purpose().map(Purpose::as_str),
        Some(STORE_KEY_PURPOSE)
    );
}

#[test]
fn data_cannot_take_the_floor_away() {
    let weak = HashMap::from([(kind(STORE_KEY_KIND), KindProps::default())]);
    let props = EntryKindRules::new(weak).props_of(&kind(STORE_KEY_KIND));
    assert!(props.generated_only() && props.bound_door() && props.purpose().is_some());
}

#[test]
fn a_kind_that_is_not_listed_has_no_property() {
    assert!(
        EntryKindRules::default()
            .props_of(&kind("password"))
            .is_plain()
    );
}

#[test]
fn data_can_add_a_property_to_another_kind() {
    let data = HashMap::from([(kind("token"), KindProps::new(true, false, None))]);
    let props = EntryKindRules::new(data).props_of(&kind("token"));
    assert!(props.generated_only() && !props.bound_door());
}
