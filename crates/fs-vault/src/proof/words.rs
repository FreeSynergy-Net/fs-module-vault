//! The sentence a prompt shows for a challenge: what the person approves.
//!
//! Pattern: Strategy ([`ChallengeWords`]) + Template Method data ([`TemplateWords`]) - the words are given as data (text objects with
//! placeholders `{entry}` and `{door}`); no readable sentence is written in this crate. A template that would hide the entry or the
//! door makes no words at all, so a person can never be asked to approve something they cannot see.

use std::collections::HashMap;

use fs_vault_envelope::ConfirmLine;

use super::challenge::{Challenge, Verb};

/// The placeholder for the entry label.
const ENTRY: &str = "{entry}";
/// The placeholder for the door name.
const DOOR: &str = "{door}";

/// Says what a challenge asks, as one checked sentence. `None` = it cannot be said, so it is not asked (fail closed).
pub trait ChallengeWords: Send + Sync {
    /// The sentence for `challenge`: names the verb, the entry label and the door.
    fn say(&self, challenge: &Challenge) -> Option<ConfirmLine>;
}

/// One template per verb, resolved by the caller from the text objects in the person's language.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateWords {
    templates: HashMap<Verb, String>,
}

impl TemplateWords {
    /// The words, or `None` when a verb has no template or a template lacks `{entry}` or `{door}`.
    #[must_use]
    pub fn new(mut template_of: impl FnMut(Verb) -> Option<String>) -> Option<Self> {
        let mut templates = HashMap::new();
        for verb in Verb::ALL {
            let t = template_of(verb)?;
            if !t.contains(ENTRY) || !t.contains(DOOR) {
                return None;
            }
            templates.insert(verb, t);
        }
        Some(Self { templates })
    }
}

impl ChallengeWords for TemplateWords {
    fn say(&self, challenge: &Challenge) -> Option<ConfirmLine> {
        let t = self.templates.get(&challenge.verb)?;
        // The door name and the label are values from the vault (checked, no control character): the line check still runs on the whole.
        ConfirmLine::new(
            t.replace(ENTRY, challenge.label.as_str())
                .replace(DOOR, &challenge.door.to_string()),
        )
    }
}
