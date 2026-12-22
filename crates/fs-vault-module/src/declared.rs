//! The declaration of the vault: one command for each `VaultAction`, no more.
//!
//! Pattern: Factory (the table the service enforces from, `VaultAction::ALL` + `is_person_work`, becomes the facts of the contract).
//! Whether an action is for people only or for a module seat is the action's own fact; only the AS2 activity word is data here.

use fs_kernel_interfaces::module::{CommandFacts, Declaration};
use fs_kernel_interfaces::vault::VaultAction;
use fs_kernel_types::{CheckedName, CommandKey, KindName};

/// The activity words, by wire word of the action.
const VERBS: &str = include_str!("../data/verbs.toml");

/// The kind of object the vault's commands are for (the same word the service's stamp uses).
const KIND: &str = "Entry";

/// Why no declaration could be made: a fact is missing or not a word of the contract. Never a guess, never a default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unspecified(pub String);

impl std::fmt::Display for Unspecified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the vault declaration is not complete: {}", self.0)
    }
}

impl std::error::Error for Unspecified {}

/// The declaration of the vault, from the actions of the service and the activity words.
///
/// # Errors
/// An action has no activity word, or a word is not one of the contract: the module does not build (fail closed).
pub fn declaration() -> Result<Declaration, Unspecified> {
    declaration_from(VERBS)
}

/// [`declaration`] over the activity words `verbs` (a TOML table by wire word): the seam of the tests, where a word is taken away.
///
/// # Errors
/// As [`declaration`].
pub fn declaration_from(verbs: &str) -> Result<Declaration, Unspecified> {
    let verbs: toml::Table = verbs
        .parse()
        .map_err(|e: toml::de::Error| Unspecified(e.message().to_owned()))?;
    // The equality holds both ways: a word that is no action of the service is a line that declares nothing and hides a typo.
    if let Some(stray) = verbs.keys().find(|word| {
        !VaultAction::ALL
            .iter()
            .any(|a| a.word().as_str() == word.as_str())
    }) {
        return Err(Unspecified(format!(
            "`{stray}` is no action of the service"
        )));
    }
    let kind = KindName::parse(KIND).map_err(|e| Unspecified(e.to_string()))?;
    let mut commands = Vec::new();
    for action in VaultAction::ALL {
        let word = action.word().as_str();
        let activity = verbs
            .get(word)
            .and_then(toml::Value::as_str)
            .ok_or_else(|| Unspecified(format!("no activity for the action `{word}`")))?;
        let key = CommandKey::parse(&format!("vault.{word}"))
            .map_err(|e| Unspecified(format!("`vault.{word}`: {e}")))?;
        let facts = CommandFacts::new(key, kind.clone(), activity);
        // The person's own work only for a person at their own connection; `Lease` is what a module's seat asks for.
        commands.push(if action.is_person_work() {
            facts.for_people_only()
        } else {
            facts.for_module_seats_only()
        });
    }
    Declaration::of(commands).map_err(|r| Unspecified(r.detail().to_owned()))
}
