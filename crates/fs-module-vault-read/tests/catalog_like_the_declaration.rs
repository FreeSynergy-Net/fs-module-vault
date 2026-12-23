//! The installed `catalog/commands.json` says what the declaration says: one command for each action of the service, with the same audience
//! (people only for a person's work, module seat only for `lease`) and the same activity. A package that declared less or more than the module
//! enforces would be a second truth; this row keeps the two equal.
//!
//! Pattern: Specification (the file the packager copies, against the declaration the module builds from the service's own table).

use std::collections::BTreeMap;

use fs_module_vault_read::declaration;

fn catalog() -> serde_json::Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../catalog/commands.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("catalog/commands.json"))
        .expect("json")
}

#[test]
fn the_installed_commands_are_the_declared_commands() {
    let declared = declaration().expect("the declaration");
    let file = catalog();
    let rows: BTreeMap<String, &serde_json::Value> = file["commands"]
        .as_array()
        .expect("commands")
        .iter()
        .map(|c| (c["capability"].as_str().expect("capability").to_owned(), c))
        .collect();
    let keys: Vec<&str> = declared.keys().collect();
    assert_eq!(rows.len(), keys.len(), "the same number of commands");
    for key in keys {
        let facts = declared.get(key).expect("declared");
        let row = rows
            .get(key)
            .unwrap_or_else(|| panic!("`{key}` is not in catalog/commands.json"));
        assert_eq!(
            row["human_only"].as_bool(),
            Some(facts.human_only),
            "{key} human_only"
        );
        assert_eq!(
            row["seat_only"].as_bool(),
            Some(facts.seat_only),
            "{key} seat_only"
        );
        // What the command does to the data, from its activity word (the words of `fs_module::Access`): Read reads, Delete removes, the rest writes.
        let access = match facts.activity.as_str() {
            "Read" => "read",
            "Delete" => "delete",
            _ => "write",
        };
        assert_eq!(row["access"].as_str(), Some(access), "{key} access");
        assert_eq!(
            row["call"].as_str(),
            Some("FormSource.invoke"),
            "{key} call"
        );
        assert_eq!(
            row["activity"].as_str(),
            Some(facts.activity.as_str()),
            "{key} activity"
        );
        assert_eq!(
            row["object"].as_str(),
            Some(facts.kind.to_string().as_str()),
            "{key} object"
        );
    }
}

/// Every label of an installed command has a text in both languages (the packager refuses a missing language and a pair gap).
#[test]
fn every_label_has_a_text_in_english_and_german() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../");
    let file = catalog();
    for lang in ["en", "de"] {
        let texts = std::fs::read_to_string(format!("{root}texts/{lang}.mf2")).expect("texts");
        for command in file["commands"].as_array().expect("commands") {
            let label = command["label"].as_str().expect("label");
            assert!(
                texts.lines().any(|l| l.starts_with(&format!("{label} = "))),
                "{lang}.mf2 has no text for `{label}`"
            );
        }
    }
}
