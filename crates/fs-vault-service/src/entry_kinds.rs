//! The properties of the kinds of entries, from data: `data/entry-kinds.toml`, held to the floors in code.
//!
//! Pattern: Factory over a Value Object - the text is parsed once into [`EntryKindRules`] (fs-vault), which forces the floors on.
//! A word is refused with a stable problem; nothing is guessed.

use std::collections::HashMap;

use fs_vault::kind_rules::{EntryKindRules, KindProps};
use fs_vault::meta::{Kind, Purpose};

/// The shipped default (`data/entry-kinds.toml`).
pub const KINDS_SOURCE: &str = include_str!("../data/entry-kinds.toml");

/// Why a kinds text was refused; a stable word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KindsProblem {
    /// The text is no TOML.
    NotToml,
    /// A kind word, a property or a purpose is not well formed.
    Shape,
}

/// The rules a TOML text names.
///
/// # Errors
/// [`KindsProblem`].
pub fn parse(text: &str) -> Result<EntryKindRules, KindsProblem> {
    let table: toml::Table = text.parse().map_err(|_| KindsProblem::NotToml)?;
    let mut kinds = HashMap::new();
    if let Some(listed) = table.get("kinds") {
        for (word, props) in listed.as_table().ok_or(KindsProblem::Shape)? {
            let kind = Kind::new(word).map_err(|_| KindsProblem::Shape)?;
            kinds.insert(
                kind,
                props_of(props.as_table().ok_or(KindsProblem::Shape)?)?,
            );
        }
    }
    Ok(EntryKindRules::new(kinds))
}

fn props_of(table: &toml::Table) -> Result<KindProps, KindsProblem> {
    let flag = |key: &str| match table.get(key) {
        None => Ok(false),
        Some(value) => value.as_bool().ok_or(KindsProblem::Shape),
    };
    let purpose = match table.get("purpose") {
        None => None,
        Some(value) => {
            let word = value.as_str().ok_or(KindsProblem::Shape)?;
            Some(Purpose::new(word).map_err(|_| KindsProblem::Shape)?)
        }
    };
    Ok(KindProps::new(
        flag("generated-only")?,
        flag("bound-door")?,
        purpose,
    ))
}

/// The shipped default.
///
/// # Panics
/// Never: the shipped file is checked by a test.
#[must_use]
pub fn standard() -> EntryKindRules {
    parse(KINDS_SOURCE).expect("the shipped entry kinds data is well formed")
}
