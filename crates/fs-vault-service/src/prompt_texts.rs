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

/// The texts of the person's repair of the audit log: the full set of [`parse`] with the unseal lines replaced by the repair's own two lines
/// (`repair_prompt`, `repair_description`), so the person sees what the password authorizes. `None` when one line is missing or invalid.
#[must_use]
pub fn parse_repair(data: &str) -> Option<PromptTexts> {
    let table: toml::Table = data.parse().ok()?;
    let line = |key: &str| PromptLine::new(table.get(key)?.as_str()?);
    Some(PromptTexts {
        unseal_prompt: line("repair_prompt")?,
        unseal_description: line("repair_description")?,
        ..parse(data)?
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

/// How the vault itself is named in a sentence about an act on it (the `{entry}` of such a sentence), or `None` when the data has no
/// valid label.
#[must_use]
pub fn vault_label(data: &str) -> Option<fs_vault::Label> {
    let table: toml::Table = data.parse().ok()?;
    fs_vault::Label::new(table.get("vault_label")?.as_str()?).ok()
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
    fn the_allow_sentence_must_name_the_asking_door_too() {
        let no_asker = SHIPPED.replace(" (asked by {asker})", "");
        assert!(parse_words(&no_asker).is_none());
    }

    #[test]
    fn the_vault_has_a_label_in_the_shipped_words() {
        assert!(vault_label(SHIPPED).is_some());
        assert!(vault_label("x = 1").is_none());
    }

    #[test]
    fn the_repair_has_its_own_lines_and_names_what_it_does() {
        let texts = parse_repair(SHIPPED).unwrap();
        let normal = parse(SHIPPED).unwrap();
        assert_ne!(texts.unseal_description, normal.unseal_description);
        assert!(SHIPPED.contains("repair the audit log"));
        assert!(parse_repair(&SHIPPED.replace("repair_description", "x")).is_none());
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
