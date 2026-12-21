//! The words of the password prompt, read from shipped data.
//!
//! Pattern: Adapter (data to value object) - the file `data/prompt-texts.toml` is parsed once at the edge into [`PromptTexts`]; a
//! missing or malformed line makes no texts at all (the prompt is never shown with a half set).

use fs_vault::TemplateWords;
use fs_vault_pinentry::{PromptLine, PromptTexts};

/// The shipped words.
pub const SHIPPED: &str = include_str!("../data/prompt-texts.toml");

/// The texts of `data` (a TOML table of the six lines), or `None` when one is missing, is not text or is not a valid line.
#[must_use]
pub fn parse(data: &str) -> Option<PromptTexts> {
    let table: toml::Table = data.parse().ok()?;
    let line = |key: &str| PromptLine::new(table.get(key)?.as_str()?);
    Some(PromptTexts {
        unseal_prompt: line("unseal_prompt")?,
        unseal_description: line("unseal_description")?,
        seal_prompt: line("seal_prompt")?,
        seal_description: line("seal_description")?,
        seal_repeat: line("seal_repeat")?,
        seal_mismatch: line("seal_mismatch")?,
        confirm_prompt: line("confirm_prompt")?,
    })
}

/// The sentences of a consent or a change (one template per verb, key `confirm_<verb>`), or `None` when one is missing or hides the
/// entry or the door.
#[must_use]
pub fn parse_words(data: &str) -> Option<TemplateWords> {
    let table: toml::Table = data.parse().ok()?;
    TemplateWords::new(|verb| {
        Some(
            table
                .get(&format!("confirm_{}", verb.word()))?
                .as_str()?
                .to_owned(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_sentences_name_the_entry_and_the_door_for_every_verb() {
        assert!(parse_words(SHIPPED).is_some());
        let hides = SHIPPED.replace("asked by {door}", "asked");
        assert!(parse_words(&hides).is_none());
    }

    #[test]
    fn the_shipped_words_are_a_full_set() {
        assert!(parse(SHIPPED).is_some());
    }

    #[test]
    fn a_missing_or_bad_line_makes_no_texts() {
        let without = SHIPPED.replace("seal_repeat", "other_key");
        assert!(parse(&without).is_none());
        let broken = SHIPPED.replace("Vault password\"", "two\\nlines\"");
        assert!(parse(&broken).is_none());
        assert!(parse("not toml = = =").is_none());
    }
}
