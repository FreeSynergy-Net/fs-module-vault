//! The sentence a prompt shows for a challenge: what the person approves.
//!
//! Pattern: Strategy ([`ChallengeWords`]) + Template Method data ([`TemplateWords`]) - the words are given as data (text objects with
//! placeholders `{entry}` and `{door}`); no readable sentence is written in this crate. A template that would hide the entry or the
//! door makes no words at all, so a person can never be asked to approve something they cannot see.

use std::collections::HashMap;

use fs_vault_envelope::ConfirmLine;
use unicode_general_category::{GeneralCategory, get_general_category};

use super::challenge::{Challenge, Verb};

/// The placeholder for the entry label.
const ENTRY: &str = "{entry}";
/// The placeholder for the door name.
const DOOR: &str = "{door}";
/// The placeholder for the asking door (the `allow` sentence must have it: the door that is given consent is not the one that asks).
const ASKER: &str = "{asker}";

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
    /// The words, or `None` when a verb has no template or a template lacks `{entry}` or `{door}` (the `allow` template also needs `{asker}`).
    #[must_use]
    pub fn new(mut template_of: impl FnMut(Verb) -> Option<String>) -> Option<Self> {
        let mut templates = HashMap::new();
        for verb in Verb::ALL {
            let t = template_of(verb)?;
            if !t.contains(ENTRY)
                || !t.contains(DOOR)
                || (verb == Verb::Allow && !t.contains(ASKER))
            {
                return None;
            }
            templates.insert(verb, t);
        }
        Some(Self { templates })
    }
}

/// The longest label a prompt shows (a longer one could push the door name out of sight).
const SHOWN_LABEL_MAX_CHARS: usize = 64;

/// Characters that change how a line is drawn or hide text: every format character by Unicode category (Cf: bidi marks and overrides,
/// isolates, zero-width, soft hyphen, the whole tag block), the line and paragraph separators, characters this Unicode version does not
/// know yet (a later version may make one a format character), private-use characters, characters this Unicode version does not
/// know yet (a later version may make one a format character) and private-use characters, the combining grapheme joiner (it is
/// invisible), and the quote marks a template uses to fence the label.
fn spoofs(c: char) -> bool {
    matches!(
        get_general_category(c),
        GeneralCategory::Format
            | GeneralCategory::LineSeparator
            | GeneralCategory::ParagraphSeparator
            | GeneralCategory::Unassigned
            | GeneralCategory::PrivateUse
    ) || matches!(
        c,
        '"' | '\u{201C}' | '\u{201D}' | '\u{201E}' | '\u{00AB}' | '\u{00BB}' | '\u{034F}'
    )
}

/// The label as a prompt may show it: short, and with nothing that rewrites the sentence around it. A label that is not fit to be
/// shown is no label here, so the action is not asked (fail closed).
fn shown(label: &str) -> Option<&str> {
    (label.chars().count() <= SHOWN_LABEL_MAX_CHARS && !label.chars().any(spoofs)).then_some(label)
}

impl ChallengeWords for TemplateWords {
    fn say(&self, challenge: &Challenge) -> Option<ConfirmLine> {
        let template = self.templates.get(&challenge.verb)?;
        let label = shown(challenge.label.as_str())?;
        let door = challenge.door.to_string();
        let asker = challenge.asker.to_string();
        // ONE pass over the template: what is put in is never looked at again, so a label that reads `{door}` stays a label.
        let mut out =
            String::with_capacity(template.len() + label.len() + door.len() + asker.len());
        let mut rest = template.as_str();
        while let Some(at) = rest.find('{') {
            out.push_str(&rest[..at]);
            rest = &rest[at..];
            if let Some(tail) = rest.strip_prefix(ENTRY) {
                out.push_str(label);
                rest = tail;
            } else if let Some(tail) = rest.strip_prefix(DOOR) {
                out.push_str(&door);
                rest = tail;
            } else if let Some(tail) = rest.strip_prefix(ASKER) {
                out.push_str(&asker);
                rest = tail;
            } else {
                out.push('{');
                rest = &rest[1..];
            }
        }
        out.push_str(rest);
        ConfirmLine::new(out)
    }
}
