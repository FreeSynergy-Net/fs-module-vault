//! The words the prompt shows: given as data, never written in this crate.
//!
//! Pattern: Value Object (parse, don't validate) - a [`PromptLine`] is one checked line; [`PromptTexts`] is the set the prompt
//! needs. The caller resolves them from the text objects of the module (`vault.passphrase.seal.prompt`, ...) in the language of
//! the person, so no readable sentence lives in this crate (CLAUDE.md 7a.8, 7a.12).

/// One line of the prompt: not empty, no line break and no control character (the Assuan protocol is line based, so a line
/// break inside a text would end the command and start another one).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptLine(String);

impl PromptLine {
    /// The line, or `None` when it is empty or holds a control character.
    #[must_use]
    pub fn new(text: impl Into<String>) -> Option<Self> {
        let text = text.into();
        (!text.is_empty() && !text.chars().any(char::is_control)).then_some(Self(text))
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The texts of the prompt for both purposes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptTexts {
    /// Title of the prompt that opens an existing vault.
    pub unseal_prompt: PromptLine,
    /// Explanation under it.
    pub unseal_description: PromptLine,
    /// Title of the prompt that sets a new password.
    pub seal_prompt: PromptLine,
    /// Explanation under it.
    pub seal_description: PromptLine,
    /// Label of the second field that repeats the new password.
    pub seal_repeat: PromptLine,
    /// What is said when the two typed passwords differ.
    pub seal_mismatch: PromptLine,
    /// Title of the prompt that asks for a consent or a change (the description is the sentence naming the action).
    pub confirm_prompt: PromptLine,
}

/// Words for the tests of this workspace (never shipped): the real ones come from the text objects.
///
/// # Panics
/// Never: the fixed words are valid lines.
#[cfg(any(test, feature = "testing"))]
#[must_use]
pub fn test_texts() -> PromptTexts {
    let line = |t: &str| PromptLine::new(t).unwrap();
    PromptTexts {
        unseal_prompt: line("test.unseal.prompt"),
        unseal_description: line("test.unseal.description"),
        seal_prompt: line("test.seal.prompt"),
        seal_description: line("test.seal.description"),
        seal_repeat: line("test.seal.repeat"),
        seal_mismatch: line("test.seal.mismatch"),
        confirm_prompt: line("test.confirm.prompt"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_one_checked_line() {
        assert!(PromptLine::new("Vault password").is_some());
        assert!(PromptLine::new("").is_none());
        assert!(PromptLine::new("a\nSETPROMPT b").is_none());
        assert!(PromptLine::new("tab\there").is_none());
    }
}
