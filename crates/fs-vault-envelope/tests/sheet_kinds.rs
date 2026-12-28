//! The rows over the sheet of the secret kinds: the objects ARE the secrets, but no kind holds the secret VALUE, a kind that anybody
//! could widen, or a word that makes an old copy of a secret.

use toml::Table;

const SHEET: &str = include_str!("../../../sheet/commands.toml");
const KINDS: [(&str, &str); 3] = [
    ("passwords", "Password"),
    ("keys", "Key"),
    ("tokens", "Token"),
];

fn sheet() -> Table {
    SHEET.parse().expect("the sheet is TOML")
}

fn kinds(sheet: &Table) -> Vec<&Table> {
    sheet["kinds"]
        .as_array()
        .expect("kinds")
        .iter()
        .map(|k| k.as_table().expect("a kind"))
        .collect()
}

fn fields(kind: &Table) -> Vec<&Table> {
    kind["field"]
        .as_array()
        .expect("fields")
        .iter()
        .map(|f| f.as_table().expect("a field"))
        .collect()
}

#[test]
fn the_three_secret_kinds_are_there_and_nothing_else() {
    let sheet = sheet();
    let found: Vec<(&str, &str)> = kinds(&sheet)
        .iter()
        .map(|k| {
            (
                k["kind"].as_str().expect("kind"),
                k["object"].as_str().expect("object"),
            )
        })
        .collect();
    assert_eq!(found, KINDS);
}

#[test]
fn no_kind_has_a_field_that_could_hold_the_secret_value() {
    let sheet = sheet();
    for kind in kinds(&sheet) {
        for field in fields(kind) {
            let name = field["name"].as_str().expect("name");
            for bad in [
                "value",
                "secret",
                "material",
                "plain",
                "cleartext",
                "content",
            ] {
                assert!(
                    !name.contains(bad),
                    "kind {}: field `{name}` could hold the value",
                    kind["kind"]
                );
            }
        }
    }
}

#[test]
fn every_kind_is_closed_to_an_ai_and_owner_only() {
    let sheet = sheet();
    assert_eq!(sheet["rights"].as_str(), Some("owner-only"));
    for kind in kinds(&sheet) {
        assert_eq!(kind["ai_access"].as_str(), Some("no"), "{}", kind["kind"]);
    }
}

#[test]
fn state_version_and_rotation_are_set_by_the_vault_words_only() {
    let sheet = sheet();
    for kind in kinds(&sheet) {
        for field in fields(kind) {
            let name = field["name"].as_str().expect("name");
            if ["state", "version", "rotated"].contains(&name) {
                assert_eq!(
                    field["read_only"].as_bool(),
                    Some(true),
                    "kind {}: `{name}` must be read only",
                    kind["kind"]
                );
            }
        }
    }
}

#[test]
fn no_kind_takes_a_set_that_keeps_old_versions_of_a_secret() {
    let sheet = sheet();
    for kind in kinds(&sheet) {
        for set in kind["sets"].as_array().expect("sets") {
            let name = set["set"].as_str().expect("set");
            assert!(
                !name.contains("versions") && !name.contains("layer"),
                "kind {}: set `{name}` would keep a copy of a secret",
                kind["kind"]
            );
        }
    }
}

#[test]
fn a_delete_asks_for_the_revision_the_owner_saw() {
    let sheet = sheet();
    for kind in kinds(&sheet) {
        let words = kind["words"].as_array().expect("words");
        let delete = words
            .iter()
            .find(|w| w["word"].as_str() == Some("delete"))
            .expect("a delete word");
        assert_eq!(delete["expect"].as_str(), Some("required"));
    }
}

#[test]
fn every_label_has_an_english_and_a_german_text() {
    for file in [
        include_str!("../../../sheet/texts/en.mf2"),
        include_str!("../../../sheet/texts/de.mf2"),
    ] {
        for line in SHEET.lines() {
            if let Some((_, rest)) = line.split_once("label = \"") {
                let key = rest.split('"').next().expect("a key");
                assert!(
                    file.lines().any(|l| l.starts_with(&format!("{key} = "))),
                    "text for `{key}` is missing"
                );
            }
            if let Some((_, rest)) = line.split_once("ask = \"") {
                let key = rest.split('"').next().expect("a key");
                assert!(
                    file.lines().any(|l| l.starts_with(&format!("{key} = "))),
                    "text for `{key}` is missing"
                );
            }
        }
    }
}
