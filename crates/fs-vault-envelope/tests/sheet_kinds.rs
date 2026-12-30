//! The rows over the sheet of the secret kinds: the objects ARE the secrets, but no kind holds the secret VALUE, a kind that anybody
//! could widen, or a word that makes an old copy of a secret.

use toml::Table;

const SHEET: &str = include_str!("../../../sheet/commands.toml");
const KINDS: [(&str, &str); 4] = [
    ("passwords", "Password"),
    ("keys", "Key"),
    ("tokens", "Token"),
    ("signing-keys", "SigningKey"),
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
fn the_four_secret_kinds_are_there_and_nothing_else() {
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

/// The exact field set of every kind: a new field (a `password`, a `pin`, a `note`) is a decision, never a slip.
const FIELD_SETS: [(&str, &[&str]); 4] = [
    (
        "passwords",
        &[
            "label", "account", "address", "purpose", "state", "version", "rotated",
        ],
    ),
    (
        "keys",
        &[
            "label",
            "purpose",
            "generated",
            "state",
            "version",
            "rotated",
        ],
    ),
    (
        "tokens",
        &[
            "label", "service", "expires", "purpose", "state", "version", "rotated",
        ],
    ),
    (
        "signing-keys",
        &[
            "label",
            "fingerprint",
            "generated",
            "state",
            "version",
            "rotated",
        ],
    ),
];

#[test]
fn every_kind_has_exactly_its_pinned_fields_and_none_can_hold_the_secret_value() {
    let sheet = sheet();
    for (kind, expected) in FIELD_SETS {
        let found = kinds(&sheet)
            .into_iter()
            .find(|k| k["kind"].as_str() == Some(kind))
            .expect("the kind");
        let names: Vec<&str> = fields(found)
            .iter()
            .map(|f| f["name"].as_str().expect("name"))
            .collect();
        assert_eq!(names, expected, "kind {kind}");
    }
}

#[test]
fn every_part_has_exactly_the_doors_and_every_part_field_is_read_only() {
    let sheet = sheet();
    for kind in kinds(&sheet) {
        let parts = kind["part"].as_array().expect("parts");
        assert_eq!(parts.len(), 1, "kind {}", kind["kind"]);
        let part = parts[0].as_table().expect("a part");
        assert_eq!(part["name"].as_str(), Some("doors"));
        let names: Vec<&str> = part["field"]
            .as_array()
            .expect("part fields")
            .iter()
            .map(|f| f["name"].as_str().expect("name"))
            .collect();
        assert_eq!(names, ["door", "agreed"], "kind {}", kind["kind"]);
        for field in part["field"].as_array().expect("part fields") {
            assert_eq!(
                field["read_only"].as_bool(),
                Some(true),
                "kind {}: a door is added only by the `door agree` word of the owner in person, never by a generic word",
                kind["kind"]
            );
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

#[test]
fn a_signing_key_names_no_purpose_and_its_fingerprint_is_set_by_the_vault_only() {
    let sheet = sheet();
    let signing = kinds(&sheet)
        .into_iter()
        .find(|k| k["kind"].as_str() == Some("signing-keys"))
        .expect("the signing-key kind");
    let fields = fields(signing);
    assert!(
        fields.iter().all(|f| f["name"].as_str() != Some("purpose")),
        "what a signing key signs for is the vault's purposes data, never a field anybody could widen"
    );
    let fingerprint = fields
        .iter()
        .find(|f| f["name"].as_str() == Some("fingerprint"))
        .expect("the fingerprint");
    assert_eq!(fingerprint["read_only"].as_bool(), Some(true));
}
